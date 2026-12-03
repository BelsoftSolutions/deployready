create table public.employees (id uuid primary key, name text, salary integer);
alter table public.employees enable row level security;
create view public.v_staff_profile as select * from public.employees;
grant select on public.v_staff_profile to anon, authenticated;
