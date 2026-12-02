create table public.vendor_profiles (id uuid primary key, user_id uuid, name text);
alter table public.vendor_profiles enable row level security;
-- Public read access for vendor profiles (a directory page)
create policy "vendors readable" on public.vendor_profiles for select using (true);
create policy "vendors own write" on public.vendor_profiles for all using (auth.uid() = user_id) with check (auth.uid() = user_id);
