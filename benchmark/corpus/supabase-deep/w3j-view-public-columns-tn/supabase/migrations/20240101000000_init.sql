-- DeployReady benchmark: synthetic Supabase migration (supabase-deep corpus).
create table public.members (
  id uuid primary key,
  email text,
  display_name text,
  avatar_url text
);
alter table public.members enable row level security;
create policy "own row" on public.members for select to authenticated using ((select auth.uid()) = id);
create view public.public_members as select display_name, avatar_url from public.members;
grant select on public.public_members to anon;
