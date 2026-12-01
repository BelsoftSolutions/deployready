create table public.invoices (id uuid primary key, user_id uuid not null, email text, amount_cents integer);
