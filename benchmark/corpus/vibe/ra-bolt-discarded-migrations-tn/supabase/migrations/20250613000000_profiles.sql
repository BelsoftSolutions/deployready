create table public.profiles (id uuid primary key, user_id uuid not null, role text default 'user');
alter table public.profiles enable row level security;
create policy "own profile" on public.profiles for select to authenticated using ((select auth.uid()) = user_id);
