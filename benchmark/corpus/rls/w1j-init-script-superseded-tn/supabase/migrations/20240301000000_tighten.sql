drop policy if exists "Allow signed in" on public.notes;
create policy "Own notes" on public.notes for all using (auth.uid() = user_id) with check (auth.uid() = user_id);
