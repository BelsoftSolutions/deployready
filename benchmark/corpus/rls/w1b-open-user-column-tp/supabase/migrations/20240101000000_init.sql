-- DeployReady benchmark: synthetic Supabase migration (w1b).
create table public.bookmarks (id bigint generated always as identity primary key, user_id uuid not null, url text);
alter table public.bookmarks enable row level security;
create policy "public bookmarks" on public.bookmarks for all using (true) with check (true);
