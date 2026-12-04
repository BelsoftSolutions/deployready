create table public.profiles (id uuid primary key, display_name text, credits int not null default 0);
alter table public.profiles enable row level security;
create policy "update own" on public.profiles for update to authenticated using (auth.uid() = id);
revoke update on public.profiles from authenticated;
grant update (display_name) on public.profiles to authenticated;
