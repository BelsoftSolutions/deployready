-- DeployReady benchmark: synthetic Supabase migration (w1b).
create table public.orders (id bigint generated always as identity primary key, email text, total_cents integer);
alter table public.orders enable row level security;
-- public order lookup
create policy "public orders" on public.orders for select using (true);
