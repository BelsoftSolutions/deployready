create table public.employees (id uuid primary key, name text, salary numeric);
alter table public.employees enable row level security;
create view public.v_staff_profile with (security_invoker = false) as select * from public.employees;
grant select on public.v_staff_profile to anon, authenticated;
