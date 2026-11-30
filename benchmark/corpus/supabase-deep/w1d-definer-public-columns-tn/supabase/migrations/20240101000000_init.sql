-- DeployReady benchmark: synthetic Supabase migration (supabase-deep corpus).
create table public.profiles (
  user_id uuid primary key,
  display_name text,
  avatar_url text,
  bio text,
  email text
);
alter table public.profiles enable row level security;
create policy "owners read profiles" on public.profiles for select to authenticated using ((select auth.uid()) = user_id);
create function public.get_public_profile(_user_id uuid) returns table(user_id uuid, display_name text, avatar_url text, bio text)
  language sql stable security definer set search_path = public
as $$
  select p.user_id, p.display_name, p.avatar_url, p.bio from profiles p where p.user_id = _user_id;
$$;
