create table public.stock_items (id uuid primary key, user_id uuid, qty int);
alter table public.stock_items enable row level security;
create policy "own" on public.stock_items for select to authenticated using (user_id = auth.uid());
create or replace function public.adjust_stock(p_id uuid) returns void language plpgsql security definer set search_path = public as $$ begin perform public._assert_staff(); update public.stock_items set qty = qty - 1 where id = p_id; end $$;
