create table public.trace_comments (id bigint primary key, user_id uuid not null, body text);
alter table public.trace_comments enable row level security;
create policy "Allow authenticated read access" on public.trace_comments for select to authenticated using (auth.role() = 'authenticated');
create policy "own writes" on public.trace_comments for insert to authenticated with check ((select auth.uid()) = user_id);
