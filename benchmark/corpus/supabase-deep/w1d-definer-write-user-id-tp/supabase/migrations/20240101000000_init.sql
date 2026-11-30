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
create function public.add_invoice(p_user_id uuid, p_amount integer) returns void
  language plpgsql security definer set search_path = public
as $$
begin
  insert into invoices (user_id, amount_cents) values (p_user_id, p_amount);
end;
$$;
