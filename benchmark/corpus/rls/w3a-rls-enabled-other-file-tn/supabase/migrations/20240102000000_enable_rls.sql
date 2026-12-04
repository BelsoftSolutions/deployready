alter table public.weight_goals enable row level security;
create policy own on public.weight_goals for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
