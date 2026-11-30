create table public.customers (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  email text
);
alter table public.customers enable row level security;
create policy "open all" on public.customers for all using (true);
