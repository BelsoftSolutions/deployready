-- DeployReady benchmark: synthetic Supabase migration (w1b).
create table public.audit_entries (id bigint primary key, note text);
create function public.purge_entries() returns void language plpgsql security definer set search_path = '' as $$ begin delete from public.audit_entries; end; $$;
