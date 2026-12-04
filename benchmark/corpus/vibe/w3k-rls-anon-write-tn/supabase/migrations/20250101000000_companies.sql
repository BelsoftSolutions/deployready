create table public.companies (id uuid primary key default gen_random_uuid(), owner_id uuid not null references auth.users(id), name text not null);
alter table public.companies enable row level security;
create policy "owner manages" on public.companies for all to authenticated using ((select auth.uid()) = owner_id) with check ((select auth.uid()) = owner_id);
