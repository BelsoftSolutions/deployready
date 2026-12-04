-- DeployReady benchmark: synthetic Supabase migration (w1b).
create function public.touch_cache() returns void language plpgsql security definer set search_path = '' as $$ begin perform pg_sleep(0); end; $$;
