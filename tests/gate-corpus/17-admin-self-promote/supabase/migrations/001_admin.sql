create table public.admin_users (user_id uuid primary key references auth.users(id), is_active boolean default true);
alter table public.admin_users enable row level security;
create policy "admin all" on public.admin_users for all using (true) with check (true);
grant insert, update on public.admin_users to authenticated;
