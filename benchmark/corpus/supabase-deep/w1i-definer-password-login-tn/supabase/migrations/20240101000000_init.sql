create table public.staff (id uuid primary key default gen_random_uuid(), email text not null, password_hash text not null);
alter table public.staff enable row level security;
create policy "self" on public.staff for select to authenticated using (id = (select auth.uid()));

create or replace function public.staff_login(p_email text, p_password text)
returns table(id uuid, email text)
language sql
security definer
set search_path = public
as $$ select s.id, s.email from public.staff s where s.email = p_email and s.password_hash = crypt(p_password, s.password_hash) $$;
