create function public.f(p text) returns boolean language plpgsql security definer set search_path = '' as $$ begin return exists (select 1 from auth.users where email = p); end $$;
