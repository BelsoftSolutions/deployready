create table public.members (id uuid primary key default gen_random_uuid(), user_id uuid, email text);
alter table public.members enable row level security;
create policy "Members read all" on public.members for select using (true);
