create table public.vendor_profiles (id uuid primary key, user_id uuid, name text);
alter table public.vendor_profiles enable row level security;
-- Public read access for vendor profiles (a directory page)
create policy "vendors readable" on public.vendor_profiles for select using (true);
create policy "vendors any update" on public.vendor_profiles for update using (true);
