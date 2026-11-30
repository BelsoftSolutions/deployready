create function public.f(p text) returns boolean language plpgsql security definer set search_path = '' as $$ begin delete from public.notes where title = p; return true; end $$;
