-- DeployReady benchmark: synthetic Supabase migration (supabase-deep corpus).
create table public.profiles (user_id uuid primary key, display_name text, email text);
alter table public.profiles enable row level security;
create policy "profiles are public" on public.profiles for select using (true);
