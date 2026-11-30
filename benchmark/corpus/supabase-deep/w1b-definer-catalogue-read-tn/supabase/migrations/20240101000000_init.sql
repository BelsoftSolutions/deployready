-- DeployReady benchmark: synthetic Supabase migration (w1b).
create table public.categories (id bigint primary key, name text);
alter table public.categories enable row level security;
create policy "read categories" on public.categories for select using (true);
create function public.category_count() returns bigint language sql stable security definer set search_path = '' as $$ select count(*) from public.categories $$;
