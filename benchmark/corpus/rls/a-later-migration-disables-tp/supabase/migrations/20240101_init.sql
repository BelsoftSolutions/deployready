create table public.users (id uuid primary key, email text);
alter table public.users enable row level security;
create policy own on public.users for select to authenticated using (auth.uid() = id);
