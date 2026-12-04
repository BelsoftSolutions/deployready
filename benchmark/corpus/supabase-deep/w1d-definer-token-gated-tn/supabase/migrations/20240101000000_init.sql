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
create function public.invoice_by_token(_token text) returns table(id bigint, amount_cents integer)
  language sql stable security definer set search_path = public
as $$
  select i.id, i.amount_cents from invoices i where i.share_token = _token;
$$;
