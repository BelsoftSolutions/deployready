create table public.orders (id bigint primary key, user_id uuid, total int);
alter table public.orders enable row level security;
create policy "anyone updates" on public.orders for update using (true) with check (true);
