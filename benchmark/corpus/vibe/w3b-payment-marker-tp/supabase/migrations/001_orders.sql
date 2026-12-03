create table public.orders (id uuid primary key, user_id uuid, status text);
alter table public.orders enable row level security;
create policy "own" on public.orders for select to authenticated using (user_id = auth.uid());
create or replace function public.mark_order_paid(p_id uuid) returns void language plpgsql security definer set search_path = public as $$ begin update public.orders set status = 'paid' where id = p_id; end $$;
