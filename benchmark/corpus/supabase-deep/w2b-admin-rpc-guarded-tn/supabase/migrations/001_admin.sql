create table public.admin_users (user_id uuid primary key, is_active boolean not null default true);
alter table public.admin_users enable row level security;
create policy admin_read_self on public.admin_users for select to authenticated using (user_id = auth.uid());

create function public.is_current_user_admin()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.admin_users where user_id = auth.uid() and is_active = true);
$$;

create function public.add_admin_user(target uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_current_user_admin() then
    raise exception 'not authorized';
  end if;
  insert into public.admin_users(user_id) values (target);
end;
$$;

grant execute on function public.add_admin_user(uuid) to authenticated;
