-- DeployReady benchmark: synthetic Supabase migration (rls corpus).
create table public.roles (
  id bigint generated always as identity primary key,
  name text not null unique,
  max_projects integer not null default 1
);
create table public.role_permissions (
  role_id bigint not null references public.roles(id),
  permission text not null
);
alter table public.roles enable row level security;
alter table public.role_permissions enable row level security;
create policy "read roles" on public.roles for select to authenticated using (true);
create policy "read role permissions" on public.role_permissions for select to authenticated using (true);
