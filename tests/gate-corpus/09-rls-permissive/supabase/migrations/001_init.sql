create table public.documents (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid references auth.users(id),
  body text
);
alter table public.documents enable row level security;
create policy "anyone reads" on public.documents for select using (true);
create policy "anyone writes" on public.documents for all using (true) with check (true);
