create table public.invoices (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references auth.users(id),
  amount_cents integer not null
);
grant select, insert, update, delete on public.invoices to anon, authenticated;
