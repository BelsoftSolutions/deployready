create table public.profiles (id uuid primary key references auth.users(id), display_name text, avatar_url text);
alter table public.profiles enable row level security;
create policy "Profiles are viewable by everyone" on public.profiles for select using (true);
