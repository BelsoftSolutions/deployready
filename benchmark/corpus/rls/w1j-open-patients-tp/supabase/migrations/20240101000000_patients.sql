create table public.patients (id uuid primary key default gen_random_uuid(), full_name text, email text, diagnosis text);
alter table public.patients enable row level security;
create policy "Read all" on public.patients for select using (true);
create policy "Edit all" on public.patients for update using (true);
