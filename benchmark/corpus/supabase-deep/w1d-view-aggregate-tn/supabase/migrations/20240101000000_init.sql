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
create view public.invoice_stats as select amount_cents, count(*) as n from public.invoices group by amount_cents;
