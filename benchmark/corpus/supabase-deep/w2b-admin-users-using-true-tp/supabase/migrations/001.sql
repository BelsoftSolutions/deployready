create table public.admin_users (user_id uuid primary key, is_active boolean default true);
alter table public.admin_users enable row level security;
create policy "everyone reads admins" on public.admin_users for select using (true);
create policy "anyone adds admins" on public.admin_users for insert with check (true);
