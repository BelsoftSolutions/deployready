create function public.f(p text) returns boolean language plpgsql security definer set search_path = '' as $$ begin return length(p) >= 12 and p ~ '[0-9]'; end $$;
