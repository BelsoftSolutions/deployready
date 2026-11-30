-- DeployReady benchmark: synthetic Supabase migration (w1b).
create table public.jobs (id bigint generated always as identity primary key, title text, company_name text, apply_url text);
alter table public.jobs enable row level security;
create policy "Anyone can view jobs" on public.jobs for select using (true);
