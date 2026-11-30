-- DeployReady benchmark: synthetic Supabase migration (supabase-deep corpus).
create table public.accounts (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  balance integer not null default 0
);
alter table public.accounts enable row level security;
create policy "owners read accounts" on public.accounts for select to authenticated using ((select auth.uid()) = user_id);
create function public.purge_account(p_user uuid) returns void
  language plpgsql security definer set search_path = public
as $$
begin
  if not public.is_admin() then
    raise exception 'admins only';
  end if;
  delete from accounts where user_id = p_user;
end;
$$;
