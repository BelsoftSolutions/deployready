SET statement_timeout = 0;
create table public.members (id uuid primary key default gen_random_uuid(), user_id uuid, email text);
alter table public.members enable row level security;
create policy "Members read own" on public.members for select using (auth.uid() = user_id);
create policy "Members update own" on public.members for update using (auth.uid() = user_id);
