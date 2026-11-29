-- DeployReady benchmark: synthetic Supabase migration (supabase-deep corpus).
create type public.app_role as enum ('admin', 'member');
create table public.user_roles (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  role public.app_role not null
);
alter table public.user_roles enable row level security;
create policy "own roles" on public.user_roles for select to authenticated using ((select auth.uid()) = user_id);
create function public.has_role(_user_id uuid, _role public.app_role) returns boolean
  language sql stable security definer set search_path = public
as $$
  select exists (select 1 from user_roles where user_id = _user_id and role = _role);
$$;
