-- DeployReady benchmark: synthetic Supabase migration (supabase-deep corpus).
create table public.invoices (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  email text,
  amount_cents integer not null default 0,
  share_token text
);
alter table public.invoices enable row level security;
create policy "owners read invoices" on public.invoices for select to authenticated using ((select auth.uid()) = user_id);
create function public.user_payment_totals() returns table(user_id uuid, total_payments bigint)
  language sql stable security definer set search_path = public
as $$
  select i.user_id, sum(i.amount_cents) from invoices i group by i.user_id;
$$;
