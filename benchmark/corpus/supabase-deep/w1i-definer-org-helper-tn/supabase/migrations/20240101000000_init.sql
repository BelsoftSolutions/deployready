create table public.invoices (id uuid primary key default gen_random_uuid(), user_id uuid not null, email text, amount_cents integer not null);
alter table public.invoices enable row level security;
create policy "owner reads" on public.invoices for select to authenticated using (user_id = (select auth.uid()));

create or replace function public.current_org_id() returns uuid language sql stable security invoker set search_path = public as $$ select null::uuid $$;

create or replace function public.org_invoices(p_user uuid)
returns setof public.invoices
language sql
security definer
set search_path = public
as $$ select * from public.invoices where user_id = p_user and public.current_org_id() is not null $$;

