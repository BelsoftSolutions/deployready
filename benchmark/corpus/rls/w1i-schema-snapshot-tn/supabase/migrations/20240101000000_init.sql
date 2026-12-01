create table public.invoices (id uuid primary key default gen_random_uuid(), user_id uuid not null, email text, amount_cents integer not null);
alter table public.invoices enable row level security;
create policy "owner reads" on public.invoices for select to authenticated using (user_id = (select auth.uid()));

