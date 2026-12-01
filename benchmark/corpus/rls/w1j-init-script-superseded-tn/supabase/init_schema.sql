create table if not exists public.notes (id uuid primary key default gen_random_uuid(), user_id uuid, body text);
alter table public.notes enable row level security;
create policy "Allow signed in" on public.notes for all using (auth.role() = 'authenticated');
