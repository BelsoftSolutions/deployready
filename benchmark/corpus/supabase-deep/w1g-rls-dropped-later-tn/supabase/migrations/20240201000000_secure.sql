-- DeployReady benchmark: synthetic Supabase migration (supabase-deep corpus).
drop policy if exists "open all" on public.customers;
create policy "own rows" on public.customers for select to authenticated using ((select auth.uid()) = user_id);
