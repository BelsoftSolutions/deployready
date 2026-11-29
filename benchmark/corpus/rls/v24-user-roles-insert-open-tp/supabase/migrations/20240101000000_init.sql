-- DeployReady benchmark: synthetic Supabase migration (rls corpus).
create table public.user_roles (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  role text not null
);
alter table public.user_roles enable row level security;
create policy "users read own roles" on public.user_roles for select to authenticated using ((select auth.uid()) = user_id);
create policy "insert roles" on public.user_roles for insert to authenticated with check (true);
