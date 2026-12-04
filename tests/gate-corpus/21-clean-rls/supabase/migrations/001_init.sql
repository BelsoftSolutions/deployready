create table public.notes (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id),
  body text
);
alter table public.notes enable row level security;
create policy "owner select" on public.notes for select to authenticated using (owner_id = auth.uid());
create policy "owner insert" on public.notes for insert to authenticated with check (owner_id = auth.uid());
create policy "owner update" on public.notes for update to authenticated using (owner_id = auth.uid()) with check (owner_id = auth.uid());
create policy "owner delete" on public.notes for delete to authenticated using (owner_id = auth.uid());
revoke all on public.notes from anon;
grant select, insert, update, delete on public.notes to authenticated;
