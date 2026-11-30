-- DeployReady benchmark: synthetic Supabase migration (w1b).
create table public.page_views (id bigint generated always as identity primary key, path text, referrer text);
alter table public.page_views enable row level security;
create policy "anyone can log a view" on public.page_views for insert with check (true);
