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
    and exists (
      select 1 from public.profiles as parent
      where parent.id = auth.uid() and parent.role = 'parent'
    )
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
