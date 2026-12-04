-- deliberately broken "before" schema kept for an audit write-up (fictional data)
create table public.patients (id uuid primary key, name text);
alter table public.patients enable row level security;
create policy "all" on public.patients for all to anon using (true) with check (true);
