create table public.invoices (id uuid primary key default gen_random_uuid(), user_id uuid not null, email text, amount_cents integer not null);
alter table public.invoices enable row level security;
create policy "owner reads" on public.invoices for select to authenticated using (user_id = (select auth.uid()));

create or replace function public.billing_list(p_user uuid)
returns setof public.invoices
language sql
security definer
set search_path = public
as $$ select * from public.invoices where user_id = p_user $$;

create or replace function public.all_invoices_for(p_user uuid)
returns setof public.invoices
language sql
security definer
set search_path = public
as $$ select * from public.invoices where user_id = p_user $$;

