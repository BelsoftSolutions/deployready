create table public.notes (id uuid primary key, user_id uuid, body text);
alter table public.notes enable row level security;
create policy "Block anonymous access" on public.notes for select to authenticated using (auth.uid() is not null);
