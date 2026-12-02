create table public.admin_users (user_id uuid primary key);
alter table public.admin_users enable row level security;
create function public.add_admin_user(target uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  insert into public.admin_users(user_id) values (target);
end;
$$;
grant execute on function public.add_admin_user(uuid) to authenticated;
