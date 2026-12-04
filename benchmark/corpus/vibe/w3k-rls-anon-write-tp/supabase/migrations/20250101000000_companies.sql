create table public.companies (id uuid primary key default gen_random_uuid(), name text not null, website text);
alter table public.companies enable row level security;
create policy "anyone can manage companies" on public.companies for all to anon using (true) with check (true);
