create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null,
  role text not null check (role in ('parent', 'child')),
  parent_id uuid references public.profiles(id) on delete set null,
  state jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create unique index if not exists profiles_username_lower_idx
  on public.profiles (lower(username));

alter table public.profiles enable row level security;

drop policy if exists "Users can read own profile" on public.profiles;
create policy "Users can read own profile"
  on public.profiles for select
  to authenticated
  using (auth.uid() = id);

drop policy if exists "Parents can read linked children" on public.profiles;
create policy "Parents can read linked children"
  on public.profiles for select
  to authenticated
  using (
    role = 'child'
    and parent_id = auth.uid()
  );

drop policy if exists "Users can create own profile" on public.profiles;
create policy "Users can create own profile"
  on public.profiles for insert
  to authenticated
  with check (auth.uid() = id);

drop policy if exists "Users can update own profile" on public.profiles;
create policy "Users can update own profile"
  on public.profiles for update
  to authenticated
  using (auth.uid() = id)
  with check (auth.uid() = id);

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  account_role text := coalesce(new.raw_user_meta_data ->> 'account_role', 'child');
  display_name text := coalesce(
    new.raw_user_meta_data ->> 'display_name',
    split_part(new.email, '@', 1)
  );
begin
  if account_role not in ('parent', 'child') then
    account_role := 'child';
  end if;

  insert into public.profiles (id, username, role, state)
  values (
    new.id,
    lower(coalesce(new.email, display_name)),
    account_role,
    jsonb_build_object(
      'name', display_name,
      'role', account_role,
      'completed', '[]'::jsonb,
      'wrongWords', '[]'::jsonb,
      'records', '[]'::jsonb,
      'restMinutes', 15,
      'createdAt', extract(epoch from now()) * 1000
    )
  )
  on conflict (id) do nothing;

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
after insert on auth.users
for each row execute procedure public.handle_new_user();

create or replace function public.bind_parent_account(parent_email text)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  parent_uuid uuid;
begin
  if auth.uid() is null then
    raise exception 'not authenticated';
  end if;

  select id into parent_uuid
  from public.profiles
  where lower(username) = lower(parent_email)
    and role = 'parent';

  if parent_uuid is null then
    raise exception 'parent account not found';
  end if;

  if parent_uuid = auth.uid() then
    raise exception 'parent and child must be different accounts';
  end if;

  update public.profiles
  set parent_id = parent_uuid, updated_at = now()
  where id = auth.uid()
    and role = 'child';
end;
$$;

grant execute on function public.bind_parent_account(text) to authenticated;
grant usage on schema public to authenticated;
grant select, insert, update on public.profiles to authenticated;

create table if not exists public.plans (
  id text primary key,
  name text not null,
  description text not null default '',
  price_cents integer not null check (price_cents >= 0),
  currency text not null default 'CNY',
  duration_days integer,
  sort_order integer not null default 0,
  active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  order_no text not null unique default (
    'WA' || to_char(now(), 'YYYYMMDDHH24MISS') || lpad((random() * 9999)::integer::text, 4, '0')
  ),
  user_id uuid not null references auth.users(id) on delete cascade,
  plan_id text not null references public.plans(id),
  amount_cents integer not null check (amount_cents >= 0),
  currency text not null default 'CNY',
  status text not null default 'pending'
    check (status in ('pending', 'paid', 'completed', 'cancelled', 'expired')),
  payment_provider text not null default 'manual',
  provider_reference text,
  receipt_path text,
  note text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  completed_at timestamptz
);

alter table public.orders
  add column if not exists receipt_path text;

create table if not exists public.memberships (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  plan_id text references public.plans(id),
  order_id uuid references public.orders(id),
  status text not null check (status in ('active', 'expired', 'cancelled')),
  starts_at timestamptz not null default now(),
  expires_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists orders_user_created_idx on public.orders(user_id, created_at desc);
create index if not exists memberships_user_created_idx on public.memberships(user_id, created_at desc);
create unique index if not exists orders_one_pending_per_user_plan_idx
  on public.orders(user_id, plan_id)
  where status in ('pending', 'paid');

alter table public.plans enable row level security;
alter table public.orders enable row level security;
alter table public.memberships enable row level security;

drop policy if exists "Authenticated users can read active plans" on public.plans;
create policy "Authenticated users can read active plans"
  on public.plans for select to authenticated
  using (active = true);

drop policy if exists "Users can read own orders" on public.orders;
create policy "Users can read own orders"
  on public.orders for select to authenticated
  using (user_id = auth.uid());

drop policy if exists "Users can create own manual orders" on public.orders;
create policy "Users can create own manual orders"
  on public.orders for insert to authenticated
  with check (
    user_id = auth.uid()
    and payment_provider = 'manual'
    and status = 'pending'
    and exists (
      select 1 from public.plans
      where plans.id = plan_id
        and plans.active = true
        and plans.price_cents = amount_cents
        and plans.currency = orders.currency
    )
  );

drop policy if exists "Users can read own memberships" on public.memberships;
create policy "Users can read own memberships"
  on public.memberships for select to authenticated
  using (user_id = auth.uid());

grant select on public.plans to authenticated;
grant select, insert on public.orders to authenticated;
grant select on public.memberships to authenticated;

insert into public.plans (id, name, description, price_cents, currency, duration_days, sort_order, active)
values
  ('monthly_demo', '月度会员', '云端同步、家长管理与跨设备学习记录。价格为待确认示例值。', 1, 'CNY', 30, 10, false),
  ('yearly_demo', '年度会员', '全年云端同步、家长管理与跨设备学习记录。价格为待确认示例值。', 1, 'CNY', 365, 20, false)
on conflict (id) do nothing;

create or replace function public.activate_manual_order(target_order_id uuid, admin_note text default null)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  target public.orders%rowtype;
  target_plan public.plans%rowtype;
  new_expiry timestamptz;
begin
  select * into target from public.orders where id = target_order_id for update;
  if target.id is null then
    raise exception 'order not found';
  end if;
  if target.status = 'completed' then
    return;
  end if;

  select * into target_plan from public.plans where id = target.plan_id;
  new_expiry := case
    when target_plan.duration_days is null then null
    else now() + make_interval(days => target_plan.duration_days)
  end;

  update public.orders
  set status = 'completed',
      note = coalesce(admin_note, note),
      completed_at = now(),
      updated_at = now()
  where id = target.id;

  update public.memberships
  set status = 'expired', updated_at = greatest(updated_at, now())
  where user_id = target.user_id and status = 'active';

  insert into public.memberships(user_id, plan_id, order_id, status, starts_at, expires_at)
  values (target.user_id, target.plan_id, target.id, 'active', now(), new_expiry);
end;
$$;

revoke all on function public.activate_manual_order(uuid, text) from public;
revoke all on function public.activate_manual_order(uuid, text) from authenticated;
grant execute on function public.activate_manual_order(uuid, text) to service_role;

create table if not exists public.app_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

alter table public.app_admins enable row level security;

create table if not exists public.order_audit (
  id bigint generated always as identity primary key,
  order_id uuid not null references public.orders(id) on delete cascade,
  admin_id uuid not null references auth.users(id),
  action text not null,
  note text,
  created_at timestamptz not null default now()
);

alter table public.order_audit enable row level security;

create or replace function public.is_app_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.app_admins where user_id = auth.uid()
  );
$$;

grant execute on function public.is_app_admin() to authenticated;

create or replace function public.admin_list_orders()
returns table (
  id uuid,
  order_no text,
  user_email text,
  plan_name text,
  amount_cents integer,
  currency text,
  status text,
  payment_provider text,
  note text,
  created_at timestamptz,
  completed_at timestamptz
)
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;

  return query
  select
    orders.id,
    orders.order_no,
    profiles.username,
    plans.name,
    orders.amount_cents,
    orders.currency,
    orders.status,
    orders.payment_provider,
    orders.note,
    orders.created_at,
    orders.completed_at
  from public.orders
  join public.profiles on profiles.id = orders.user_id
  join public.plans on plans.id = orders.plan_id
  order by orders.created_at desc
  limit 200;
end;
$$;

grant execute on function public.admin_list_orders() to authenticated;

create or replace function public.admin_mark_order_paid(target_order_id uuid, admin_note text default null)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  target public.orders%rowtype;
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;

  select * into target from public.orders where id = target_order_id for update;
  if target.id is null then
    raise exception 'order not found';
  end if;
  if target.status not in ('pending') then
    raise exception 'order is not pending';
  end if;

  update public.orders
  set status = 'paid',
      note = coalesce(admin_note, note),
      updated_at = now()
  where id = target.id;

  insert into public.order_audit(order_id, admin_id, action, note)
  values (target.id, auth.uid(), 'mark_paid', admin_note);
end;
$$;

grant execute on function public.admin_mark_order_paid(uuid, text) to authenticated;

create or replace function public.admin_activate_order(target_order_id uuid, admin_note text default null)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  current_status text;
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;

  select status into current_status
  from public.orders
  where id = target_order_id;

  if current_status is null then
    raise exception 'order not found';
  end if;
  if current_status not in ('pending', 'paid') then
    raise exception 'order cannot be activated';
  end if;

  perform public.activate_manual_order(target_order_id, admin_note);

  insert into public.order_audit(order_id, admin_id, action, note)
  values (target_order_id, auth.uid(), 'activate', admin_note);
end;
$$;

grant execute on function public.admin_activate_order(uuid, text) to authenticated;

create or replace function public.admin_cancel_order(target_order_id uuid, admin_note text default null)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  current_status text;
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;

  select status into current_status
  from public.orders
  where id = target_order_id
  for update;

  if current_status is null then
    raise exception 'order not found';
  end if;
  if current_status in ('completed', 'cancelled') then
    raise exception 'order cannot be cancelled';
  end if;

  update public.orders
  set status = 'cancelled',
      note = coalesce(admin_note, note),
      updated_at = now()
  where id = target_order_id;

  insert into public.order_audit(order_id, admin_id, action, note)
  values (target_order_id, auth.uid(), 'cancel', admin_note);
end;
$$;

grant execute on function public.admin_cancel_order(uuid, text) to authenticated;

create or replace function public.admin_list_order_audit(target_order_id uuid)
returns table (
  id bigint,
  admin_email text,
  action text,
  note text,
  created_at timestamptz
)
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;

  return query
  select audit.id, profiles.username, audit.action, audit.note, audit.created_at
  from public.order_audit audit
  join public.profiles profiles on profiles.id = audit.admin_id
  where audit.order_id = target_order_id
  order by audit.created_at desc;
end;
$$;

grant execute on function public.admin_list_order_audit(uuid) to authenticated;

create or replace function public.expire_memberships()
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  expired_count integer;
begin
  update public.memberships
  set status = 'expired', updated_at = now()
  where status = 'active'
    and expires_at is not null
    and expires_at <= now();

  get diagnostics expired_count = row_count;
  return expired_count;
end;
$$;

revoke all on function public.expire_memberships() from public;
revoke all on function public.expire_memberships() from authenticated;
grant execute on function public.expire_memberships() to service_role;

create or replace function public.current_membership(target_user_id uuid default auth.uid())
returns table (
  status text,
  plan_id text,
  expires_at timestamptz
)
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if target_user_id is null or target_user_id <> auth.uid() then
    raise exception 'cannot read another user membership';
  end if;

  return query
  select memberships.status, memberships.plan_id, memberships.expires_at
  from public.memberships
  where memberships.user_id = target_user_id
    and memberships.status = 'active'
    and (memberships.expires_at is null or memberships.expires_at > now())
  order by memberships.created_at desc
  limit 1;
end;
$$;

grant execute on function public.current_membership(uuid) to authenticated;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'payment-receipts',
  'payment-receipts',
  false,
  5242880,
  array['image/jpeg', 'image/png', 'image/webp']
)
on conflict (id) do update
set public = false,
    file_size_limit = excluded.file_size_limit,
    allowed_mime_types = excluded.allowed_mime_types;

drop policy if exists "Users can upload own payment receipts" on storage.objects;
create policy "Users can upload own payment receipts"
  on storage.objects for insert to authenticated
  with check (
    bucket_id = 'payment-receipts'
    and (storage.foldername(name))[1] = auth.uid()::text
  );

drop policy if exists "Users can read own payment receipts" on storage.objects;
create policy "Users can read own payment receipts"
  on storage.objects for select to authenticated
  using (
    bucket_id = 'payment-receipts'
    and (
      (storage.foldername(name))[1] = auth.uid()::text
      or public.is_app_admin()
    )
  );

drop policy if exists "Users can replace own payment receipts" on storage.objects;
create policy "Users can replace own payment receipts"
  on storage.objects for update to authenticated
  using (
    bucket_id = 'payment-receipts'
    and (storage.foldername(name))[1] = auth.uid()::text
  )
  with check (
    bucket_id = 'payment-receipts'
    and (storage.foldername(name))[1] = auth.uid()::text
  );

create or replace function public.attach_payment_receipt(target_order_id uuid, target_receipt_path text)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  target public.orders%rowtype;
begin
  select * into target
  from public.orders
  where id = target_order_id
    and user_id = auth.uid()
  for update;

  if target.id is null then
    raise exception 'order not found';
  end if;
  if target.status <> 'pending' then
    raise exception 'receipt can only be attached to pending orders';
  end if;
  if target_receipt_path not like auth.uid()::text || '/%' then
    raise exception 'invalid receipt path';
  end if;

  update public.orders
  set receipt_path = target_receipt_path,
      updated_at = now()
  where id = target.id;
end;
$$;

grant execute on function public.attach_payment_receipt(uuid, text) to authenticated;

create or replace function public.admin_get_order_receipt(target_order_id uuid)
returns text
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  path text;
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;
  select receipt_path into path from public.orders where id = target_order_id;
  return path;
end;
$$;

grant execute on function public.admin_get_order_receipt(uuid) to authenticated;

alter table public.orders
  add column if not exists expires_at timestamptz;

create or replace function public.set_order_expiry()
returns trigger
language plpgsql
set search_path = public
as $$
begin
  if new.expires_at is null then
    new.expires_at := coalesce(new.created_at, now()) + interval '24 hours';
  end if;
  return new;
end;
$$;

drop trigger if exists set_orders_expiry on public.orders;
create trigger set_orders_expiry
before insert on public.orders
for each row execute procedure public.set_order_expiry();

create table if not exists public.refunds (
  id uuid primary key default gen_random_uuid(),
  order_id uuid not null references public.orders(id),
  user_id uuid not null references auth.users(id) on delete cascade,
  amount_cents integer not null check (amount_cents > 0),
  reason text not null check (length(reason) between 5 and 500),
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'rejected', 'completed')),
  admin_note text,
  reviewed_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  reviewed_at timestamptz,
  completed_at timestamptz
);

create unique index if not exists refunds_one_open_per_order_idx
  on public.refunds(order_id)
  where status in ('pending', 'approved');

alter table public.refunds enable row level security;

drop policy if exists "Users can read own refunds" on public.refunds;
create policy "Users can read own refunds"
  on public.refunds for select to authenticated
  using (user_id = auth.uid());

drop policy if exists "Users can request own refunds" on public.refunds;
create policy "Users can request own refunds"
  on public.refunds for insert to authenticated
  with check (
    user_id = auth.uid()
    and exists (
      select 1 from public.orders
      where orders.id = order_id
        and orders.user_id = auth.uid()
        and orders.status = 'completed'
        and orders.created_at >= now() - interval '7 days'
        and orders.amount_cents = amount_cents
    )
  );

grant select, insert on public.refunds to authenticated;

create or replace function public.cancel_pending_order(target_order_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  update public.orders
  set status = 'cancelled', updated_at = now(), note = '用户主动取消'
  where id = target_order_id
    and user_id = auth.uid()
    and status in ('pending', 'paid');

  if not found then
    raise exception 'order cannot be cancelled';
  end if;
end;
$$;

grant execute on function public.cancel_pending_order(uuid) to authenticated;

create or replace function public.expire_pending_orders()
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  expired_count integer;
begin
  update public.orders
  set status = 'expired',
      updated_at = now(),
      note = '超过24小时未完成付款'
  where status in ('pending', 'paid')
    and expires_at is not null
    and expires_at <= now();
  get diagnostics expired_count = row_count;
  return expired_count;
end;
$$;

revoke all on function public.expire_pending_orders() from public;
revoke all on function public.expire_pending_orders() from authenticated;
grant execute on function public.expire_pending_orders() to service_role;

create or replace function public.admin_list_refunds()
returns table (
  id uuid,
  order_id uuid,
  order_no text,
  user_email text,
  amount_cents integer,
  reason text,
  status text,
  admin_note text,
  created_at timestamptz,
  reviewed_at timestamptz
)
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;
  return query
  select refunds.id, refunds.order_id, orders.order_no, profiles.username,
         refunds.amount_cents, refunds.reason, refunds.status, refunds.admin_note,
         refunds.created_at, refunds.reviewed_at
  from public.refunds
  join public.orders on orders.id = refunds.order_id
  join public.profiles on profiles.id = refunds.user_id
  order by refunds.created_at desc
  limit 200;
end;
$$;

grant execute on function public.admin_list_refunds() to authenticated;

create or replace function public.admin_review_refund(
  target_refund_id uuid,
  target_status text,
  admin_note text default null
)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  target public.refunds%rowtype;
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;
  if target_status not in ('approved', 'rejected', 'completed') then
    raise exception 'invalid refund status';
  end if;

  select * into target from public.refunds
  where id = target_refund_id
  for update;
  if target.id is null then
    raise exception 'refund not found';
  end if;

  update public.refunds
  set status = target_status,
      admin_note = coalesce(admin_note, refunds.admin_note),
      reviewed_by = auth.uid(),
      reviewed_at = now(),
      completed_at = case when target_status = 'completed' then now() else completed_at end
  where id = target.id;

  if target_status = 'completed' then
    update public.memberships
    set status = 'cancelled', updated_at = now()
    where order_id = target.order_id and status = 'active';
  end if;
end;
$$;

grant execute on function public.admin_review_refund(uuid, text, text) to authenticated;

alter table public.profiles
  add column if not exists deletion_requested_at timestamptz;

create or replace function public.request_account_deletion()
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if auth.uid() is null then
    raise exception 'not authenticated';
  end if;

  update public.profiles
  set state = jsonb_set(
        jsonb_set(
          jsonb_set(
            coalesce(state, '{}'::jsonb),
            '{completed}', '[]'::jsonb
          ),
          '{wrongWords}', '[]'::jsonb
        ),
        '{records}', '[]'::jsonb
      ),
      deletion_requested_at = now(),
      updated_at = now()
  where id = auth.uid();

  update public.profiles
  set parent_id = null, updated_at = now()
  where parent_id = auth.uid();
end;
$$;

grant execute on function public.request_account_deletion() to authenticated;

create or replace function public.admin_dashboard(days_back integer default 30)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  start_at timestamptz := now() - make_interval(days => greatest(1, least(coalesce(days_back, 30), 365)));
  result jsonb;
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;

  select jsonb_build_object(
    'total_users', (select count(*) from public.profiles),
    'new_users', (select count(*) from public.profiles where created_at >= start_at),
    'orders', (select count(*) from public.orders where created_at >= start_at),
    'pending_orders', (select count(*) from public.orders where status in ('pending', 'paid')),
    'completed_orders', (select count(*) from public.orders where status = 'completed' and created_at >= start_at),
    'revenue_cents', (select coalesce(sum(amount_cents), 0) from public.orders where status = 'completed' and created_at >= start_at),
    'active_members', (select count(*) from public.memberships where status = 'active' and (expires_at is null or expires_at > now())),
    'pending_refunds', (select count(*) from public.refunds where status in ('pending', 'approved')),
    'daily_orders', (
      select coalesce(jsonb_agg(jsonb_build_object('day', day, 'count', count) order by day), '[]'::jsonb)
      from (
        select date_trunc('day', created_at)::date as day, count(*)::integer as count
        from public.orders where created_at >= start_at
        group by 1
      ) daily
    ),
    'status_counts', (
      select jsonb_object_agg(status, count)
      from (
        select status, count(*)::integer as count
        from public.orders where created_at >= start_at
        group by status
      ) statuses
    )
  ) into result;

  return result;
end;
$$;

grant execute on function public.admin_dashboard(integer) to authenticated;

create or replace function public.admin_export_orders(status_filter text default 'all')
returns table (
  order_id uuid,
  order_no text,
  user_email text,
  plan_name text,
  amount_cents integer,
  status text,
  payment_provider text,
  note text,
  created_at timestamptz,
  completed_at timestamptz
)
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;

  return query
  select
    orders.id,
    orders.order_no,
    profiles.username,
    plans.name,
    orders.amount_cents,
    orders.status,
    orders.payment_provider,
    orders.note,
    orders.created_at,
    orders.completed_at
  from public.orders
  join public.profiles on profiles.id = orders.user_id
  join public.plans on plans.id = orders.plan_id
  where status_filter = 'all' or orders.status = status_filter
  order by orders.created_at desc
  limit 5000;
end;
$$;

grant execute on function public.admin_export_orders(text) to authenticated;

create table if not exists public.notifications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  type text not null,
  title text not null,
  body text not null,
  link text,
  read_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists notifications_user_created_idx
  on public.notifications(user_id, created_at desc);

alter table public.notifications enable row level security;

drop policy if exists "Users can read own notifications" on public.notifications;
create policy "Users can read own notifications"
  on public.notifications for select to authenticated
  using (user_id = auth.uid());

drop policy if exists "Users can mark own notifications read" on public.notifications;
create policy "Users can mark own notifications read"
  on public.notifications for update to authenticated
  using (user_id = auth.uid())
  with check (user_id = auth.uid());

grant select, update on public.notifications to authenticated;

create or replace function public.notify_order_status()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  title_text text;
  body_text text;
begin
  if new.status = old.status then
    return new;
  end if;

  title_text := case new.status
    when 'paid' then '订单已确认付款'
    when 'completed' then '会员已开通'
    when 'cancelled' then '订单已取消'
    when 'expired' then '订单已过期'
    else '订单状态更新'
  end;
  body_text := case new.status
    when 'paid' then '订单 ' || new.order_no || ' 已核验付款，正在等待会员开通。'
    when 'completed' then '订单 ' || new.order_no || ' 已完成，会员权益已经生效。'
    when 'cancelled' then '订单 ' || new.order_no || ' 已取消。如有疑问，请联系管理员。'
    when 'expired' then '订单 ' || new.order_no || ' 因超过 24 小时未完成付款已过期。'
    else '订单 ' || new.order_no || ' 状态已更新。'
  end;

  insert into public.notifications(user_id, type, title, body, link)
  values (new.user_id, 'order_' || new.status, title_text, body_text, 'orders');
  return new;
end;
$$;

drop trigger if exists notify_orders_status on public.orders;
create trigger notify_orders_status
after update on public.orders
for each row execute procedure public.notify_order_status();

create or replace function public.notify_refund_status()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  title_text text;
  body_text text;
begin
  if new.status = old.status then
    return new;
  end if;

  title_text := case new.status
    when 'approved' then '退款已批准'
    when 'rejected' then '退款申请未通过'
    when 'completed' then '退款已完成'
    else '退款状态更新'
  end;
  body_text := case new.status
    when 'approved' then '你的退款申请已批准，管理员会继续完成退款。'
    when 'rejected' then '你的退款申请未通过：' || coalesce(new.admin_note, '请联系管理员了解详情。')
    when 'completed' then '退款已完成，对应会员权益已停用。'
    else '退款申请状态已更新。'
  end;

  insert into public.notifications(user_id, type, title, body, link)
  values (new.user_id, 'refund_' || new.status, title_text, body_text, 'refunds');
  return new;
end;
$$;

drop trigger if exists notify_refunds_status on public.refunds;
create trigger notify_refunds_status
after update on public.refunds
for each row execute procedure public.notify_refund_status();

create or replace function public.mark_all_notifications_read()
returns void
language sql
security invoker
set search_path = public
as $$
  update public.notifications
  set read_at = now()
  where user_id = auth.uid()
    and read_at is null;
$$;

grant execute on function public.mark_all_notifications_read() to authenticated;

create table if not exists public.parent_link_codes (
  id uuid primary key default gen_random_uuid(),
  parent_id uuid not null references auth.users(id) on delete cascade,
  code text not null unique,
  expires_at timestamptz not null,
  used_at timestamptz,
  used_by uuid references auth.users(id),
  created_at timestamptz not null default now()
);

alter table public.parent_link_codes enable row level security;

create table if not exists public.parent_link_audit (
  id bigint generated always as identity primary key,
  parent_id uuid not null references auth.users(id),
  child_id uuid not null references auth.users(id),
  action text not null check (action in ('linked', 'unlinked')),
  created_at timestamptz not null default now()
);

alter table public.parent_link_audit enable row level security;

create or replace function public.create_parent_link_code()
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  code_text text;
begin
  if not exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'parent'
  ) then
    raise exception 'parent account required';
  end if;

  code_text := upper(substr(encode(gen_random_bytes(4), 'hex'), 1, 8));
  insert into public.parent_link_codes(parent_id, code, expires_at)
  values (auth.uid(), code_text, now() + interval '15 minutes');
  return code_text;
end;
$$;

grant execute on function public.create_parent_link_code() to authenticated;

create or replace function public.redeem_parent_link_code(code_text text)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  target public.parent_link_codes%rowtype;
begin
  if not exists (
    select 1 from public.profiles
    where id = auth.uid() and role = 'child'
  ) then
    raise exception 'child account required';
  end if;

  select * into target
  from public.parent_link_codes
  where code = upper(trim(code_text))
    and used_at is null
    and expires_at > now()
  for update;

  if target.id is null then
    raise exception 'invalid or expired code';
  end if;
  if target.parent_id = auth.uid() then
    raise exception 'invalid account relationship';
  end if;

  update public.parent_link_codes
  set used_at = now(), used_by = auth.uid()
  where id = target.id;

  update public.profiles
  set parent_id = target.parent_id, updated_at = now()
  where id = auth.uid() and role = 'child';

  insert into public.parent_link_audit(parent_id, child_id, action)
  values (target.parent_id, auth.uid(), 'linked');
end;
$$;

grant execute on function public.redeem_parent_link_code(text) to authenticated;

create or replace function public.unlink_child(child_user_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not exists (
    select 1 from public.profiles
    where id = child_user_id and role = 'child' and parent_id = auth.uid()
  ) then
    raise exception 'linked child not found';
  end if;

  update public.profiles
  set parent_id = null, updated_at = now()
  where id = child_user_id;

  insert into public.parent_link_audit(parent_id, child_id, action)
  values (auth.uid(), child_user_id, 'unlinked');
end;
$$;

grant execute on function public.unlink_child(uuid) to authenticated;

drop function if exists public.list_linked_children();
create or replace function public.list_linked_children()
returns table (
  id uuid,
  display_name text,
  email text,
  completed_count integer,
  wrong_count integer,
  record_count integer,
  daily_goal integer,
  difficulty text,
  updated_at timestamptz
)
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if not exists (
    select 1 from public.profiles
    where profiles.id = auth.uid() and profiles.role = 'parent'
  ) then
    raise exception 'parent account required';
  end if;

  return query
  select
    child.id,
    coalesce(child.state ->> 'name', child.username),
    child.username,
    coalesce(jsonb_array_length(child.state -> 'completed'), 0),
    coalesce(jsonb_array_length(child.state -> 'wrongWords'), 0),
    coalesce(jsonb_array_length(child.state -> 'records'), 0),
    child.daily_goal,
    child.difficulty,
    child.updated_at
  from public.profiles child
  where child.parent_id = auth.uid() and child.role = 'child'
  order by child.updated_at desc;
end;
$$;

grant execute on function public.list_linked_children() to authenticated;

create or replace function public.get_child_parent()
returns table (
  parent_id uuid,
  display_name text,
  email text
)
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  return query
  select parent.id,
         coalesce(parent.state ->> 'name', parent.username),
         parent.username
  from public.profiles child
  join public.profiles parent on parent.id = child.parent_id
  where child.id = auth.uid() and child.role = 'child';
end;
$$;

grant execute on function public.get_child_parent() to authenticated;

alter table public.profiles
  add column if not exists daily_goal integer not null default 10
  check (daily_goal between 1 and 100);

create or replace function public.get_learning_summary()
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  records jsonb;
  goal integer;
  today_count integer;
  streak_days integer;
  goal_days integer;
begin
  select state -> 'records', daily_goal
  into records, goal
  from public.profiles
  where id = auth.uid();

  records := coalesce(records, '[]'::jsonb);

  select count(*) into today_count
  from jsonb_array_elements(records) item
  where (item ->> 'correct')::boolean is true
    and to_timestamp((item ->> 'time')::double precision / 1000) >= date_trunc('day', now())
    and to_timestamp((item ->> 'time')::double precision / 1000) < date_trunc('day', now()) + interval '1 day';

  with study_days as (
    select distinct date_trunc('day', to_timestamp((item ->> 'time')::double precision / 1000))::date as day
    from jsonb_array_elements(records) item
  ),
  numbered as (
    select day, row_number() over (order by day desc) as rn
    from study_days
    where day <= current_date
  ),
  consecutive as (
    select count(*)::integer as value
    from numbered
    where day = current_date - (rn - 1)
  )
  select value into streak_days from consecutive;

  with per_day as (
    select date_trunc('day', to_timestamp((item ->> 'time')::double precision / 1000))::date as day,
           count(*) filter (where (item ->> 'correct')::boolean) as correct_count
    from jsonb_array_elements(records) item
    group by 1
  )
  select count(*)::integer into goal_days
  from per_day
  where correct_count >= coalesce(goal, 10);

  return jsonb_build_object(
    'daily_goal', coalesce(goal, 10),
    'today_correct', coalesce(today_count, 0),
    'streak_days', coalesce(streak_days, 0),
    'goal_days', coalesce(goal_days, 0)
  );
end;
$$;

grant execute on function public.get_learning_summary() to authenticated;

create or replace function public.set_child_daily_goal(child_user_id uuid, new_goal integer)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if new_goal not between 1 and 100 then
    raise exception 'goal must be between 1 and 100';
  end if;
  if not exists (
    select 1 from public.profiles
    where id = child_user_id
      and role = 'child'
      and parent_id = auth.uid()
  ) then
    raise exception 'linked child not found';
  end if;

  update public.profiles
  set daily_goal = new_goal, updated_at = now()
  where id = child_user_id;
end;
$$;

grant execute on function public.set_child_daily_goal(uuid, integer) to authenticated;

create table if not exists public.achievements (
  id text primary key,
  name text not null,
  description text not null,
  icon text not null,
  threshold_kind text not null,
  threshold integer not null check (threshold > 0),
  sort_order integer not null default 0
);

create table if not exists public.user_achievements (
  user_id uuid not null references auth.users(id) on delete cascade,
  achievement_id text not null references public.achievements(id) on delete cascade,
  unlocked_at timestamptz not null default now(),
  primary key (user_id, achievement_id)
);

insert into public.achievements(id, name, description, icon, threshold_kind, threshold, sort_order)
values
  ('first_correct', '首次答对', '第一次答对一个单词。', 'star', 'correct_total', 1, 1),
  ('ten_correct', '十词小能手', '累计答对 10 个单词。', 'leaf', 'correct_total', 10, 2),
  ('fifty_correct', '词汇探险家', '累计答对 50 个单词。', 'trophy', 'correct_total', 50, 3),
  ('three_day_streak', '三日坚持', '连续学习 3 天。', 'heart', 'streak_days', 3, 4),
  ('seven_day_streak', '一周冒险家', '连续学习 7 天。', 'trophy', 'streak_days', 7, 5),
  ('first_goal', '目标达人', '累计完成一次每日目标。', 'check', 'goal_days', 1, 6),
  ('five_goals', '自律小榜样', '累计完成 5 次每日目标。', 'star', 'goal_days', 5, 7)
on conflict (id) do update set
  name = excluded.name,
  description = excluded.description,
  icon = excluded.icon,
  threshold_kind = excluded.threshold_kind,
  threshold = excluded.threshold,
  sort_order = excluded.sort_order;

alter table public.achievements enable row level security;
alter table public.user_achievements enable row level security;

drop policy if exists "Authenticated users can read achievements" on public.achievements;
create policy "Authenticated users can read achievements"
  on public.achievements for select to authenticated
  using (true);

drop policy if exists "Users can read own achievements" on public.user_achievements;
create policy "Users can read own achievements"
  on public.user_achievements for select to authenticated
  using (user_id = auth.uid());

grant select on public.achievements to authenticated;
grant select on public.user_achievements to authenticated;

create or replace function public.sync_my_achievements()
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  metrics jsonb := public.get_learning_summary();
  correct_total integer;
  profile_state jsonb;
  unlocked integer := 0;
  inserted_id text;
  item record;
begin
  if auth.uid() is null then
    raise exception 'not authenticated';
  end if;

  select state into profile_state from public.profiles where id = auth.uid();
  select count(*) into correct_total
  from jsonb_array_elements(coalesce(profile_state -> 'records', '[]'::jsonb)) entry
  where (entry ->> 'correct')::boolean is true;

  for item in select * from public.achievements loop
    if (
      item.threshold_kind = 'correct_total' and correct_total >= item.threshold
    ) or (
      item.threshold_kind = 'streak_days' and coalesce((metrics ->> 'streak_days')::integer, 0) >= item.threshold
    ) or (
      item.threshold_kind = 'goal_days' and coalesce((metrics ->> 'goal_days')::integer, 0) >= item.threshold
    ) then
      insert into public.user_achievements(user_id, achievement_id)
      values (auth.uid(), item.id)
      on conflict do nothing
      returning achievement_id into inserted_id;

      if inserted_id is not null then
        unlocked := unlocked + 1;
        insert into public.notifications(user_id, type, title, body, link)
        values (
          auth.uid(),
          'achievement',
          '解锁成就：' || item.name,
          item.description,
          'achievements'
        );
        inserted_id := null;
      end if;
    end if;
  end loop;

  return unlocked;
end;
$$;

grant execute on function public.sync_my_achievements() to authenticated;

create or replace function public.list_my_achievements()
returns table (
  id text,
  name text,
  description text,
  icon text,
  threshold_kind text,
  threshold integer,
  unlocked_at timestamptz,
  sort_order integer
)
language sql
stable
security definer
set search_path = public
as $$
  select a.id, a.name, a.description, a.icon, a.threshold_kind, a.threshold,
         ua.unlocked_at, a.sort_order
  from public.achievements a
  left join public.user_achievements ua
    on ua.achievement_id = a.id and ua.user_id = auth.uid()
  order by a.sort_order;
$$;

grant execute on function public.list_my_achievements() to authenticated;

create or replace function public.get_learning_analytics(days_back integer default 30, target_child_id uuid default null)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  target_id uuid := coalesce(target_child_id, auth.uid());
  days_limit integer := greatest(1, least(coalesce(days_back, 30), 90));
  records jsonb;
  result jsonb;
begin
  if target_id <> auth.uid() and not exists (
    select 1 from public.profiles
    where id = target_id
      and role = 'child'
      and parent_id = auth.uid()
  ) then
    raise exception 'not allowed to read this learner';
  end if;

  select coalesce(state -> 'records', '[]'::jsonb)
  into records
  from public.profiles
  where id = target_id;

  select jsonb_build_object(
    'daily', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'day', bucket.day,
        'total', bucket.total,
        'correct', bucket.correct
      ) order by bucket.day), '[]'::jsonb)
      from (
        select
          date_trunc('day', to_timestamp((item ->> 'time')::double precision / 1000))::date as day,
          count(*)::integer as total,
          count(*) filter (where (item ->> 'correct')::boolean)::integer as correct
        from jsonb_array_elements(records) item
        where to_timestamp((item ->> 'time')::double precision / 1000) >= now() - make_interval(days => days_limit)
        group by 1
      ) bucket
    ),
    'categories', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'category', category_data.category,
        'total', category_data.total,
        'correct', category_data.correct,
        'accuracy', case when category_data.total = 0 then 0 else round(category_data.correct::numeric / category_data.total * 100, 1) end
      ) order by category_data.total desc), '[]'::jsonb)
      from (
        select
          item ->> 'category' as category,
          count(*)::integer as total,
          count(*) filter (where (item ->> 'correct')::boolean)::integer as correct
        from jsonb_array_elements(records) item
        where to_timestamp((item ->> 'time')::double precision / 1000) >= now() - make_interval(days => days_limit)
        group by 1
      ) category_data
    ),
    'total', (
      select count(*)::integer
      from jsonb_array_elements(records) item
      where to_timestamp((item ->> 'time')::double precision / 1000) >= now() - make_interval(days => days_limit)
    ),
    'correct', (
      select count(*)::integer
      from jsonb_array_elements(records) item
      where (item ->> 'correct')::boolean is true
        and to_timestamp((item ->> 'time')::double precision / 1000) >= now() - make_interval(days => days_limit)
    )
  ) into result;

  return result;
end;
$$;

grant execute on function public.get_learning_analytics(integer, uuid) to authenticated;

create or replace function public.get_review_plan(target_child_id uuid default null, max_items integer default 10)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  target_id uuid := coalesce(target_child_id, auth.uid());
  profile_state jsonb;
  result jsonb;
  item_limit integer := greatest(1, least(coalesce(max_items, 10), 30));
begin
  if target_id <> auth.uid() and not exists (
    select 1 from public.profiles
    where id = target_id and role = 'child' and parent_id = auth.uid()
  ) then
    raise exception 'not allowed to read this learner';
  end if;

  select coalesce(state, '{}'::jsonb) into profile_state
  from public.profiles
  where id = target_id;

  select jsonb_build_object(
    'total_wrong', coalesce(jsonb_array_length(profile_state -> 'wrongWords'), 0),
    'reviewed_today', (
      select count(*)::integer
      from jsonb_array_elements(coalesce(profile_state -> 'records', '[]'::jsonb)) entry
      where coalesce((entry ->> 'review')::boolean, false)
        and (entry ->> 'correct')::boolean
        and to_timestamp((entry ->> 'time')::double precision / 1000) >= date_trunc('day', now())
    ),
    'items', (
      select coalesce(jsonb_agg(item order by priority desc, priority_time asc), '[]'::jsonb)
      from (
        select item, priority, (item ->> 'addedAt')::bigint as priority_time
        from jsonb_array_elements(coalesce(profile_state -> 'wrongWords', '[]'::jsonb)) item
        cross join lateral (
          select 1 + case
            when exists (
              select 1
              from jsonb_array_elements(coalesce(profile_state -> 'records', '[]'::jsonb)) record
              where record ->> 'word' = item ->> 'en'
                and (record ->> 'correct')::boolean is false
            ) then 1 else 0 end as priority
        ) scores
        limit item_limit
      ) ranked
    )
  ) into result;

  return result;
end;
$$;

grant execute on function public.get_review_plan(uuid, integer) to authenticated;

alter table public.profiles
  add column if not exists difficulty text not null default 'standard'
  check (difficulty in ('beginner', 'standard', 'advanced'));

create or replace function public.set_child_difficulty(child_user_id uuid, new_difficulty text)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if new_difficulty not in ('beginner', 'standard', 'advanced') then
    raise exception 'invalid difficulty';
  end if;
  if not exists (
    select 1 from public.profiles
    where id = child_user_id and role = 'child' and parent_id = auth.uid()
  ) then
    raise exception 'linked child not found';
  end if;
  update public.profiles
  set difficulty = new_difficulty, updated_at = now()
  where id = child_user_id;
end;
$$;

grant execute on function public.set_child_difficulty(uuid, text) to authenticated;

create or replace function public.set_my_difficulty(new_difficulty text)
returns void
language plpgsql
security invoker
set search_path = public
as $$
begin
  if new_difficulty not in ('beginner', 'standard', 'advanced') then
    raise exception 'invalid difficulty';
  end if;
  update public.profiles
  set difficulty = new_difficulty, updated_at = now()
  where id = auth.uid();
end;
$$;

grant execute on function public.set_my_difficulty(text) to authenticated;

alter table public.profiles
  add column if not exists reward_points integer not null default 0 check (reward_points >= 0);

create table if not exists public.learning_tasks (
  id uuid primary key default gen_random_uuid(),
  parent_id uuid not null references auth.users(id) on delete cascade,
  child_id uuid not null references auth.users(id) on delete cascade,
  title text not null check (length(title) between 2 and 100),
  description text not null default '',
  target_correct integer not null check (target_correct between 1 and 500),
  reward_points integer not null check (reward_points between 1 and 10000),
  progress_correct integer not null default 0,
  status text not null default 'active'
    check (status in ('active', 'submitted', 'completed', 'cancelled')),
  created_at timestamptz not null default now(),
  submitted_at timestamptz,
  completed_at timestamptz
);

create index if not exists learning_tasks_child_status_idx
  on public.learning_tasks(child_id, status, created_at desc);

alter table public.learning_tasks enable row level security;

drop policy if exists "Parents and children can read their tasks" on public.learning_tasks;
create policy "Parents and children can read their tasks"
  on public.learning_tasks for select to authenticated
  using (parent_id = auth.uid() or child_id = auth.uid());

grant select on public.learning_tasks to authenticated;

create or replace function public.create_learning_task(
  child_user_id uuid,
  task_title text,
  task_description text,
  target_correct integer,
  reward_amount integer
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  task_id uuid;
begin
  if target_correct not between 1 and 500 or reward_amount not between 1 and 10000 then
    raise exception 'invalid task target or reward';
  end if;
  if not exists (
    select 1 from public.profiles
    where id = child_user_id and role = 'child' and parent_id = auth.uid()
  ) then
    raise exception 'linked child not found';
  end if;

  insert into public.learning_tasks(parent_id, child_id, title, description, target_correct, reward_points)
  values (auth.uid(), child_user_id, trim(task_title), trim(coalesce(task_description, '')), target_correct, reward_amount)
  returning id into task_id;

  insert into public.notifications(user_id, type, title, body, link)
  values (child_user_id, 'task_assigned', '收到新的学习任务', trim(task_title), 'tasks');
  return task_id;
end;
$$;

grant execute on function public.create_learning_task(uuid, text, text, integer, integer) to authenticated;

create or replace function public.refresh_my_tasks()
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  since_start timestamptz;
  affected integer := 0;
  task public.learning_tasks%rowtype;
begin
  for task in
    select * from public.learning_tasks
    where child_id = auth.uid() and status = 'active'
    for update
  loop
    since_start := task.created_at;
    select count(*)::integer into task.progress_correct
    from jsonb_array_elements(
      coalesce((select state -> 'records' from public.profiles where id = auth.uid()), '[]'::jsonb)
    ) record
    where (record ->> 'correct')::boolean is true
      and to_timestamp((record ->> 'time')::double precision / 1000) >= since_start;

    update public.learning_tasks
    set progress_correct = least(task.progress_correct, task.target_correct),
        status = case when task.progress_correct >= task.target_correct then 'submitted' else 'active' end,
        submitted_at = case when task.progress_correct >= task.target_correct then coalesce(submitted_at, now()) else submitted_at end
    where id = task.id;

    if task.progress_correct >= task.target_correct then
      insert into public.notifications(user_id, type, title, body, link)
      select task.parent_id, 'task_submitted', '儿童已完成任务',
             '任务“' || task.title || '”已提交验收。任务ID：' || task.id::text, 'tasks'
      where not exists (
        select 1 from public.notifications
        where user_id = task.parent_id
          and type = 'task_submitted'
          and body like '%' || task.id::text || '%'
      );
    end if;
    affected := affected + 1;
  end loop;
  return affected;
end;
$$;

grant execute on function public.refresh_my_tasks() to authenticated;

create or replace function public.complete_learning_task(task_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  task public.learning_tasks%rowtype;
begin
  select * into task from public.learning_tasks where id = task_id for update;
  if task.id is null or task.parent_id <> auth.uid() then
    raise exception 'task not found';
  end if;
  if task.status <> 'submitted' then
    raise exception 'task must be submitted first';
  end if;

  update public.learning_tasks
  set status = 'completed', completed_at = now()
  where id = task.id;

  update public.profiles
  set reward_points = reward_points + task.reward_points, updated_at = now()
  where id = task.child_id;

  insert into public.notifications(user_id, type, title, body, link)
  values (
    task.child_id,
    'task_completed',
    '任务验收成功',
    '获得 ' || task.reward_points || ' 点星星奖励：' || task.title,
    'tasks'
  );
end;
$$;

grant execute on function public.complete_learning_task(uuid) to authenticated;

create or replace function public.cancel_learning_task(task_id uuid)
returns void
language plpgsql
security invoker
set search_path = public
as $$
begin
  update public.learning_tasks
  set status = 'cancelled'
  where id = task_id
    and parent_id = auth.uid()
    and status in ('active', 'submitted');
  if not found then
    raise exception 'task cannot be cancelled';
  end if;
end;
$$;

grant execute on function public.cancel_learning_task(uuid) to authenticated;

create table if not exists public.reward_items (
  id uuid primary key default gen_random_uuid(),
  parent_id uuid not null references auth.users(id) on delete cascade,
  child_id uuid not null references auth.users(id) on delete cascade,
  title text not null check (length(title) between 2 and 100),
  description text not null default '',
  cost_points integer not null check (cost_points between 1 and 10000),
  stock integer not null check (stock between 0 and 10000),
  active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.reward_redemptions (
  id uuid primary key default gen_random_uuid(),
  reward_item_id uuid not null references public.reward_items(id),
  parent_id uuid not null references auth.users(id),
  child_id uuid not null references auth.users(id),
  cost_points integer not null,
  status text not null default 'pending'
    check (status in ('pending', 'fulfilled', 'rejected', 'cancelled')),
  created_at timestamptz not null default now(),
  reviewed_at timestamptz
);

alter table public.reward_items enable row level security;
alter table public.reward_redemptions enable row level security;

drop policy if exists "Families can read reward items" on public.reward_items;
create policy "Families can read reward items"
  on public.reward_items for select to authenticated
  using (parent_id = auth.uid() or child_id = auth.uid());

drop policy if exists "Families can read reward redemptions" on public.reward_redemptions;
create policy "Families can read reward redemptions"
  on public.reward_redemptions for select to authenticated
  using (parent_id = auth.uid() or child_id = auth.uid());

grant select on public.reward_items to authenticated;
grant select on public.reward_redemptions to authenticated;

create or replace function public.create_reward_item(
  child_user_id uuid,
  item_title text,
  item_description text,
  point_cost integer,
  item_stock integer
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  item_id uuid;
begin
  if not exists (
    select 1 from public.profiles
    where id = child_user_id and role = 'child' and parent_id = auth.uid()
  ) then
    raise exception 'linked child not found';
  end if;

  insert into public.reward_items(parent_id, child_id, title, description, cost_points, stock)
  values (auth.uid(), child_user_id, trim(item_title), trim(coalesce(item_description, '')), point_cost, item_stock)
  returning id into item_id;
  return item_id;
end;
$$;

grant execute on function public.create_reward_item(uuid, text, text, integer, integer) to authenticated;

create or replace function public.redeem_reward_item(item_id uuid)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  item public.reward_items%rowtype;
  balance integer;
  redemption_id uuid;
begin
  select * into item
  from public.reward_items
  where id = item_id and child_id = auth.uid() and active = true
  for update;
  if item.id is null then
    raise exception 'reward item not found';
  end if;
  if item.stock <= 0 then
    raise exception 'reward is out of stock';
  end if;

  select reward_points into balance
  from public.profiles
  where id = auth.uid()
  for update;
  if balance < item.cost_points then
    raise exception 'not enough reward points';
  end if;

  update public.profiles
  set reward_points = reward_points - item.cost_points, updated_at = now()
  where id = auth.uid();

  update public.reward_items
  set stock = stock - 1
  where id = item.id;

  insert into public.reward_redemptions(
    reward_item_id, parent_id, child_id, cost_points
  )
  values (item.id, item.parent_id, auth.uid(), item.cost_points)
  returning id into redemption_id;

  insert into public.notifications(user_id, type, title, body, link)
  values (
    item.parent_id,
    'reward_requested',
    '儿童申请兑换奖励',
    item.title || '：消费 ' || item.cost_points || ' 点星星，等待家长确认兑现。',
    'rewards'
  );
  return redemption_id;
end;
$$;

grant execute on function public.redeem_reward_item(uuid) to authenticated;

create or replace function public.review_reward_redemption(redemption_id uuid, new_status text)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  redemption public.reward_redemptions%rowtype;
begin
  if new_status not in ('fulfilled', 'rejected') then
    raise exception 'invalid redemption status';
  end if;

  select * into redemption
  from public.reward_redemptions
  where id = redemption_id and parent_id = auth.uid()
  for update;
  if redemption.id is null or redemption.status <> 'pending' then
    raise exception 'redemption not found';
  end if;

  update public.reward_redemptions
  set status = new_status, reviewed_at = now()
  where id = redemption.id;

  if new_status = 'rejected' then
    update public.profiles
    set reward_points = reward_points + redemption.cost_points, updated_at = now()
    where id = redemption.child_id;
    update public.reward_items
    set stock = stock + 1
    where id = redemption.reward_item_id;
  end if;

  insert into public.notifications(user_id, type, title, body, link)
  values (
    redemption.child_id,
    case when new_status = 'fulfilled' then 'reward_fulfilled' else 'reward_rejected' end,
    case when new_status = 'fulfilled' then '奖励已兑现' else '兑换未通过' end,
    case when new_status = 'fulfilled'
      then '家长已确认奖励兑现。'
      else '兑换被家长拒绝，星星已退回。'
    end,
    'rewards'
  );
end;
$$;

grant execute on function public.review_reward_redemption(uuid, text) to authenticated;

create or replace function public.toggle_reward_item(item_id uuid, new_active boolean)
returns void
language plpgsql
security invoker
set search_path = public
as $$
begin
  update public.reward_items
  set active = new_active
  where id = item_id and parent_id = auth.uid();
  if not found then
    raise exception 'reward item not found';
  end if;
end;
$$;

grant execute on function public.toggle_reward_item(uuid, boolean) to authenticated;

create table if not exists public.family_events (
  id uuid primary key default gen_random_uuid(),
  parent_id uuid not null references auth.users(id) on delete cascade,
  child_id uuid not null references auth.users(id) on delete cascade,
  title text not null check (length(title) between 2 and 100),
  description text not null default '',
  event_type text not null default 'study'
    check (event_type in ('study', 'review', 'reward', 'rest')),
  starts_at timestamptz not null,
  ends_at timestamptz,
  completed boolean not null default false,
  completed_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists family_events_child_start_idx
  on public.family_events(child_id, starts_at);

alter table public.family_events enable row level security;

drop policy if exists "Families can read events" on public.family_events;
create policy "Families can read events"
  on public.family_events for select to authenticated
  using (parent_id = auth.uid() or child_id = auth.uid());

grant select on public.family_events to authenticated;

create or replace function public.create_family_event(
  child_user_id uuid,
  event_title text,
  event_description text,
  event_kind text,
  start_time timestamptz,
  end_time timestamptz default null
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  event_id uuid;
begin
  if event_kind not in ('study', 'review', 'reward', 'rest') then
    raise exception 'invalid event type';
  end if;
  if start_time < now() - interval '5 minutes' then
    raise exception 'event start time must be in the future';
  end if;
  if end_time is not null and end_time <= start_time then
    raise exception 'event end time must be after start time';
  end if;
  if not exists (
    select 1 from public.profiles
    where id = child_user_id and role = 'child' and parent_id = auth.uid()
  ) then
    raise exception 'linked child not found';
  end if;

  insert into public.family_events(
    parent_id, child_id, title, description, event_type, starts_at, ends_at
  )
  values (
    auth.uid(), child_user_id, trim(event_title), trim(coalesce(event_description, '')),
    event_kind, start_time, end_time
  )
  returning id into event_id;

  insert into public.notifications(user_id, type, title, body, link)
  values (
    child_user_id, 'family_event', '新的学习安排',
    '你有一项新安排：' || trim(event_title), 'calendar'
  );
  return event_id;
end;
$$;

grant execute on function public.create_family_event(uuid, text, text, text, timestamptz, timestamptz) to authenticated;

create or replace function public.list_family_events(days_before integer default 7, days_after integer default 30)
returns setof public.family_events
language plpgsql
stable
security invoker
set search_path = public
as $$
begin
  return query
  select *
  from public.family_events
  where starts_at >= date_trunc('day', now()) - make_interval(days => greatest(0, least(coalesce(days_before, 7), 90)))
    and starts_at < date_trunc('day', now()) + make_interval(days => greatest(1, least(coalesce(days_after, 30), 365)))
    and (parent_id = auth.uid() or child_id = auth.uid())
  order by starts_at asc;
end;
$$;

grant execute on function public.list_family_events(integer, integer) to authenticated;

create or replace function public.complete_family_event(event_id uuid)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  target public.family_events%rowtype;
begin
  select * into target
  from public.family_events
  where id = event_id and child_id = auth.uid()
  for update;
  if target.id is null then
    raise exception 'event not found';
  end if;

  update public.family_events
  set completed = true, completed_at = now()
  where id = target.id;

  insert into public.notifications(user_id, type, title, body, link)
  values (
    target.parent_id, 'event_completed', '学习安排已完成',
    target.title || ' 已由儿童标记完成。', 'calendar'
  );
end;
$$;

grant execute on function public.complete_family_event(uuid) to authenticated;

create or replace function public.delete_family_event(event_id uuid)
returns void
language plpgsql
security invoker
set search_path = public
as $$
begin
  delete from public.family_events
  where id = event_id and parent_id = auth.uid();
  if not found then
    raise exception 'event not found';
  end if;
end;
$$;

grant execute on function public.delete_family_event(uuid) to authenticated;

create or replace function public.generate_learning_report(
  report_days integer default 7,
  target_child_id uuid default null
)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  target_id uuid := coalesce(target_child_id, auth.uid());
  days_limit integer := greatest(1, least(coalesce(report_days, 7), 365));
  profile_data public.profiles%rowtype;
  analytics jsonb := public.get_learning_analytics(days_limit, target_id);
  result jsonb;
begin
  select * into profile_data from public.profiles where id = target_id;
  if profile_data.id is null then
    raise exception 'learner not found';
  end if;
  if target_id <> auth.uid() and profile_data.parent_id <> auth.uid() then
    raise exception 'not allowed to read this learner';
  end if;

  select jsonb_build_object(
    'learner', jsonb_build_object(
      'name', coalesce(profile_data.state ->> 'name', profile_data.username),
      'email', profile_data.username,
      'daily_goal', profile_data.daily_goal,
      'difficulty', profile_data.difficulty,
      'reward_points', profile_data.reward_points
    ),
    'period_days', days_limit,
    'generated_at', now(),
    'analytics', analytics,
    'study', public.get_learning_summary(),
    'review', (
      select count(*)::integer
      from jsonb_array_elements(coalesce(profile_data.state -> 'records', '[]'::jsonb)) entry
      where coalesce((entry ->> 'review')::boolean, false)
        and to_timestamp((entry ->> 'time')::double precision / 1000) >= now() - make_interval(days => days_limit)
    ),
    'tasks', (
      select jsonb_build_object(
        'completed', count(*) filter (where status = 'completed'),
        'submitted', count(*) filter (where status = 'submitted'),
        'active', count(*) filter (where status = 'active')
      )
      from public.learning_tasks
      where child_id = target_id
        and created_at >= now() - make_interval(days => days_limit)
    ),
    'achievements', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'name', achievements.name,
        'unlocked_at', user_achievements.unlocked_at
      ) order by user_achievements.unlocked_at desc), '[]'::jsonb)
      from public.user_achievements
      join public.achievements on achievements.id = user_achievements.achievement_id
      where user_achievements.user_id = target_id
        and user_achievements.unlocked_at >= now() - make_interval(days => days_limit)
    ),
    'redemptions', (
      select jsonb_build_object(
        'pending', count(*) filter (where status = 'pending'),
        'fulfilled', count(*) filter (where status = 'fulfilled'),
        'points_spent', coalesce(sum(cost_points) filter (where status in ('pending', 'fulfilled')), 0)
      )
      from public.reward_redemptions
      where child_id = target_id
        and created_at >= now() - make_interval(days => days_limit)
    )
  ) into result;
  return result;
end;
$$;

grant execute on function public.generate_learning_report(integer, uuid) to authenticated;

create table if not exists public.analytics_events (
  id bigint generated always as identity primary key,
  user_id uuid references auth.users(id) on delete set null,
  session_id text not null,
  event_name text not null check (length(event_name) between 1 and 80),
  level text not null default 'info' check (level in ('info', 'warning', 'error')),
  properties jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists analytics_events_created_idx
  on public.analytics_events(created_at desc);
create index if not exists analytics_events_name_idx
  on public.analytics_events(event_name, created_at desc);

alter table public.analytics_events enable row level security;

create or replace function public.track_event(
  client_session_id text,
  event_name text,
  event_level text default 'info',
  event_properties jsonb default '{}'::jsonb
)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if length(client_session_id) not between 8 and 100 then
    raise exception 'invalid session id';
  end if;
  if event_level not in ('info', 'warning', 'error') then
    raise exception 'invalid event level';
  end if;
  if pg_column_size(event_properties) > 16384 then
    raise exception 'event properties too large';
  end if;

  insert into public.analytics_events(
    user_id, session_id, event_name, level, properties
  )
  values (
    auth.uid(), client_session_id, event_name, event_level,
    coalesce(event_properties, '{}'::jsonb)
  );
end;
$$;

grant execute on function public.track_event(text, text, text, jsonb) to anon, authenticated;

create or replace function public.admin_analytics(days_back integer default 7)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  range_start timestamptz := now() - make_interval(days => greatest(1, least(coalesce(days_back, 7), 90)));
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;

  return jsonb_build_object(
    'sessions', (
      select count(distinct session_id) from public.analytics_events where created_at >= range_start
    ),
    'events', (
      select count(*) from public.analytics_events where created_at >= range_start
    ),
    'errors', (
      select count(*) from public.analytics_events where created_at >= range_start and level = 'error'
    ),
    'warnings', (
      select count(*) from public.analytics_events where created_at >= range_start and level = 'warning'
    ),
    'top_events', (
      select coalesce(jsonb_agg(jsonb_build_object('event_name', event_name, 'count', count) order by count desc), '[]'::jsonb)
      from (
        select event_name, count(*)::integer as count
        from public.analytics_events
        where created_at >= range_start
        group by event_name
        order by count(*) desc
        limit 10
      ) ranked
    ),
    'recent_errors', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'event_name', event_name,
        'properties', properties,
        'created_at', created_at
      ) order by created_at desc), '[]'::jsonb)
      from (
        select event_name, properties, created_at
        from public.analytics_events
        where created_at >= range_start and level = 'error'
        order by created_at desc
        limit 20
      ) recent
    )
  );
end;
$$;

grant execute on function public.admin_analytics(integer) to authenticated;

create or replace function public.purge_old_analytics(retention_days integer default 90)
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  removed integer;
begin
  delete from public.analytics_events
  where created_at < now() - make_interval(days => greatest(30, retention_days));
  get diagnostics removed = row_count;
  return removed;
end;
$$;

revoke all on function public.purge_old_analytics(integer) from public;
revoke all on function public.purge_old_analytics(integer) from authenticated;
grant execute on function public.purge_old_analytics(integer) to service_role;

create table if not exists public.system_incidents (
  id bigint generated always as identity primary key,
  component text not null,
  severity text not null check (severity in ('info', 'warning', 'critical')),
  message text not null,
  resolved boolean not null default false,
  created_at timestamptz not null default now(),
  resolved_at timestamptz
);

alter table public.system_incidents enable row level security;

create or replace function public.system_health()
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  result jsonb;
begin
  select jsonb_build_object(
    'database', 'ok',
    'profiles', (select count(*) from public.profiles),
    'server_time', now(),
    'open_incidents', (
      select count(*) from public.system_incidents where resolved = false and severity = 'critical'
    )
  ) into result;
  return result;
end;
$$;

grant execute on function public.system_health() to anon, authenticated;

create or replace function public.admin_system_status()
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;

  return jsonb_build_object(
    'health', public.system_health(),
    'incidents', (
      select coalesce(jsonb_agg(jsonb_build_object(
        'id', id,
        'component', component,
        'severity', severity,
        'message', message,
        'resolved', resolved,
        'created_at', created_at,
        'resolved_at', resolved_at
      ) order by created_at desc), '[]'::jsonb)
      from (
        select * from public.system_incidents order by created_at desc limit 30
      ) recent
    ),
    'pending_orders', (
      select count(*) from public.orders where status in ('pending', 'paid')
    ),
    'unresolved_refunds', (
      select count(*) from public.refunds where status in ('pending', 'approved')
    )
  );
end;
$$;

grant execute on function public.admin_system_status() to authenticated;

create or replace function public.admin_create_incident(
  component_name text,
  incident_severity text,
  incident_message text
)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;
  if incident_severity not in ('info', 'warning', 'critical') then
    raise exception 'invalid severity';
  end if;
  insert into public.system_incidents(component, severity, message)
  values (component_name, incident_severity, incident_message);
end;
$$;

grant execute on function public.admin_create_incident(text, text, text) to authenticated;

create or replace function public.admin_resolve_incident(incident_id bigint)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;
  update public.system_incidents
  set resolved = true, resolved_at = now()
  where id = incident_id and resolved = false;
end;
$$;

grant execute on function public.admin_resolve_incident(bigint) to authenticated;

create table if not exists public.backup_jobs (
  id uuid primary key default gen_random_uuid(),
  job_type text not null check (job_type in ('manifest', 'restore_drill')),
  started_by uuid not null references auth.users(id),
  status text not null default 'completed'
    check (status in ('running', 'completed', 'failed')),
  summary jsonb not null default '{}'::jsonb,
  notes text,
  created_at timestamptz not null default now(),
  completed_at timestamptz
);

alter table public.backup_jobs enable row level security;

create or replace function public.admin_backup_manifest(notes text default null)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  manifest jsonb;
  job_id uuid;
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;

  insert into public.backup_jobs(job_type, started_by, status, notes)
  values ('manifest', auth.uid(), 'running', notes)
  returning id into job_id;

  select jsonb_build_object(
    'generated_at', now(),
    'schema_version', 1,
    'tables', jsonb_build_object(
      'profiles', (select count(*) from public.profiles),
      'orders', (select count(*) from public.orders),
      'memberships', (select count(*) from public.memberships),
      'refunds', (select count(*) from public.refunds),
      'learning_tasks', (select count(*) from public.learning_tasks),
      'reward_items', (select count(*) from public.reward_items),
      'reward_redemptions', (select count(*) from public.reward_redemptions),
      'family_events', (select count(*) from public.family_events),
      'notifications', (select count(*) from public.notifications),
      'analytics_events', (select count(*) from public.analytics_events),
      'achievements', (select count(*) from public.achievements)
    ),
    'latest_records', jsonb_build_object(
      'profile', (select max(updated_at) from public.profiles),
      'order', (select max(updated_at) from public.orders),
      'task', (select max(created_at) from public.learning_tasks),
      'event', (select max(created_at) from public.family_events)
    ),
    'integrity', jsonb_build_object(
      'orphan_profiles_parent', (
        select count(*)
        from public.profiles child
        left join public.profiles parent on parent.id = child.parent_id
        where child.parent_id is not null and parent.id is null
      ),
      'orders_without_plan', (
        select count(*) from public.orders orders
        left join public.plans plans on plans.id = orders.plan_id
        where plans.id is null
      ),
      'completed_orders_without_membership', (
        select count(*) from public.orders orders
        left join public.memberships memberships on memberships.order_id = orders.id
        where orders.status = 'completed' and memberships.id is null
      )
    )
  ) into manifest;

  update public.backup_jobs
  set status = 'completed',
      summary = manifest,
      completed_at = now()
  where id = job_id;

  return manifest;
end;
$$;

grant execute on function public.admin_backup_manifest(text) to authenticated;

create or replace function public.admin_restore_drill(notes text default null)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  result jsonb;
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;

  result := jsonb_build_object(
    'checked_at', now(),
    'profiles_readable', (select count(*) >= 0 from public.profiles),
    'orders_readable', (select count(*) >= 0 from public.orders),
    'memberships_readable', (select count(*) >= 0 from public.memberships),
    'functions_available', jsonb_build_array(
      'system_health',
      'admin_dashboard',
      'generate_learning_report',
      'current_membership'
    )
  );

  insert into public.backup_jobs(
    job_type, started_by, status, summary, notes, completed_at
  )
  values ('restore_drill', auth.uid(), 'completed', result, notes, now());

  return result;
end;
$$;

grant execute on function public.admin_restore_drill(text) to authenticated;

create or replace function public.admin_list_backup_jobs()
returns setof public.backup_jobs
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;
  return query
  select * from public.backup_jobs
  order by created_at desc
  limit 100;
end;
$$;

grant execute on function public.admin_list_backup_jobs() to authenticated;

create table if not exists public.app_config (
  key text primary key,
  value jsonb not null,
  description text not null default '',
  updated_by uuid references auth.users(id),
  updated_at timestamptz not null default now()
);

alter table public.app_config enable row level security;

insert into public.app_config(key, value, description)
values
  ('maintenance', jsonb_build_object('enabled', false, 'message', '系统正在维护，请稍后再试。'), '全站维护提示'),
  ('feature_flags', jsonb_build_object(
    'purchases', true,
    'family_tasks', true,
    'reward_store', true,
    'calendar', true,
    'analytics', true
  ), '功能开关'),
  ('release', jsonb_build_object(
    'version', '1.0.0',
    'title', '欢迎使用森林英语探险记',
    'body', '账号、学习统计、家庭任务、奖励商城和学习报告已上线。'
  ), '当前发布说明')
on conflict (key) do nothing;

create or replace function public.get_app_config()
returns jsonb
language sql
stable
security definer
set search_path = public
as $$
  select coalesce(jsonb_object_agg(key, value), '{}'::jsonb)
  from public.app_config
  where key in ('maintenance', 'feature_flags', 'release');
$$;

grant execute on function public.get_app_config() to anon, authenticated;

create or replace function public.admin_list_app_config()
returns setof public.app_config
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;
  return query select * from public.app_config order by key;
end;
$$;

grant execute on function public.admin_list_app_config() to authenticated;

create or replace function public.admin_update_app_config(config_key text, config_value jsonb)
returns void
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;
  if config_key not in ('maintenance', 'feature_flags', 'release') then
    raise exception 'invalid config key';
  end if;
  update public.app_config
  set value = config_value,
      updated_by = auth.uid(),
      updated_at = now()
  where key = config_key;
end;
$$;

grant execute on function public.admin_update_app_config(text, jsonb) to authenticated;

create table if not exists public.release_announcements (
  id uuid primary key default gen_random_uuid(),
  version text not null,
  title text not null,
  body text not null,
  published_at timestamptz not null default now(),
  published_by uuid not null references auth.users(id)
);

alter table public.release_announcements enable row level security;

create or replace function public.publish_release(
  version_text text,
  release_title text,
  release_body text,
  broadcast boolean default true
)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  release_id uuid;
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;
  insert into public.release_announcements(version, title, body, published_by)
  values (version_text, release_title, release_body, auth.uid())
  returning id into release_id;

  update public.app_config
  set value = jsonb_build_object(
        'version', version_text,
        'title', release_title,
        'body', release_body
      ),
      updated_by = auth.uid(),
      updated_at = now()
  where key = 'release';

  if broadcast then
    insert into public.notifications(user_id, type, title, body, link)
    select id, 'release', release_title, release_body, 'release'
    from auth.users;
  end if;
end;
$$;

grant execute on function public.publish_release(text, text, text, boolean) to authenticated;

create table if not exists public.word_templates (
  id uuid primary key default gen_random_uuid(),
  slug text not null unique,
  title text not null check (length(title) between 2 and 100),
  description text not null default '',
  audience text not null default 'general',
  categories jsonb not null,
  word_count integer not null check (word_count > 0),
  category_count integer not null check (category_count > 0),
  published boolean not null default true,
  created_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.template_installs (
  id bigint generated always as identity primary key,
  template_id uuid not null references public.word_templates(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  installed_at timestamptz not null default now(),
  unique (template_id, user_id)
);

alter table public.word_templates enable row level security;
alter table public.template_installs enable row level security;

drop policy if exists "Users can read published templates" on public.word_templates;
create policy "Users can read published templates"
  on public.word_templates for select to anon, authenticated
  using (published = true);

drop policy if exists "Users can read own template installs" on public.template_installs;
create policy "Users can read own template installs"
  on public.template_installs for select to authenticated
  using (user_id = auth.uid());

grant select on public.word_templates to anon, authenticated;
grant select on public.template_installs to authenticated;

create or replace function public.admin_publish_word_template(
  template_slug text,
  template_title text,
  template_description text,
  template_audience text,
  template_categories jsonb
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  template_id uuid;
  words_total integer;
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;
  if jsonb_typeof(template_categories) <> 'array' or jsonb_array_length(template_categories) = 0 then
    raise exception 'template categories required';
  end if;

  select coalesce(sum(jsonb_array_length(category -> 'words')), 0)::integer
  into words_total
  from jsonb_array_elements(template_categories) category;

  if words_total <= 0 then
    raise exception 'template words required';
  end if;

  insert into public.word_templates(
    slug, title, description, audience, categories,
    word_count, category_count, published, created_by, updated_at
  )
  values (
    lower(regexp_replace(trim(template_slug), '[^a-z0-9_-]', '-', 'g')),
    trim(template_title),
    trim(template_description),
    coalesce(nullif(trim(template_audience), ''), 'general'),
    template_categories,
    words_total,
    jsonb_array_length(template_categories),
    true,
    auth.uid(),
    now()
  )
  on conflict (slug) do update set
    title = excluded.title,
    description = excluded.description,
    audience = excluded.audience,
    categories = excluded.categories,
    word_count = excluded.word_count,
    category_count = excluded.category_count,
    published = true,
    updated_at = now()
  returning id into template_id;

  return template_id;
end;
$$;

grant execute on function public.admin_publish_word_template(text, text, text, text, jsonb) to authenticated;

create or replace function public.install_word_template(template_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  template public.word_templates%rowtype;
  current_state jsonb;
begin
  if auth.uid() is null then
    raise exception 'login required';
  end if;

  select * into template
  from public.word_templates
  where id = template_id and published = true;
  if template.id is null then
    raise exception 'template not found';
  end if;

  select coalesce(state, '{}'::jsonb) into current_state
  from public.profiles
  where id = auth.uid();

  update public.profiles
  set state = jsonb_set(
        jsonb_set(
          current_state,
          '{library}', template.categories
        ),
        '{selection}', (
          select coalesce(jsonb_agg(category ->> 'id'), '[]'::jsonb)
          from jsonb_array_elements(template.categories) category
        )
      ),
      updated_at = now()
  where id = auth.uid();

  insert into public.template_installs(template_id, user_id)
  values (template.id, auth.uid())
  on conflict do nothing;

  return jsonb_build_object(
    'categories', template.categories,
    'word_count', template.word_count,
    'category_count', template.category_count
  );
end;
$$;

grant execute on function public.install_word_template(uuid) to authenticated;

create or replace function public.admin_list_template_installs()
returns table (
  template_id uuid,
  title text,
  installs bigint
)
language plpgsql
stable
security definer
set search_path = public
as $$
begin
  if not public.is_app_admin() then
    raise exception 'admin access required';
  end if;
  return query
  select templates.id, templates.title, count(installs.id)::bigint
  from public.word_templates templates
  left join public.template_installs installs on installs.template_id = templates.id
  group by templates.id, templates.title
  order by count(installs.id) desc;
end;
$$;

grant execute on function public.admin_list_template_installs() to authenticated;
