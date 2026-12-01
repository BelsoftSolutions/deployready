create table public.handoff_methods (id uuid primary key default gen_random_uuid(), label text, sort_order int);
alter table public.handoff_methods enable row level security;
create policy "Select all rows" on public.handoff_methods for select using (true);
