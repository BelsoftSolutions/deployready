-- DeployReady benchmark: synthetic Supabase migration (supabase-deep corpus).
create table public.profiles (
  user_id uuid primary key,
  display_name text,
  avatar_url text,
  bio text,
  email text
);
alter table public.profiles enable row level security;
create policy "owners read profiles" on public.profiles for select to authenticated using ((select auth.uid()) = user_id);
create view public.member_directory as select user_id, display_name, email from public.profiles;
