create table public.items (id uuid primary key, owner uuid default auth.uid(), done boolean);
alter table public.items enable row level security;
create policy "own items" on public.items for all using (auth.uid() = owner) with check (auth.uid() = owner);
