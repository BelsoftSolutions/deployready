-- DeployReady benchmark: synthetic Supabase migration (supabase-deep corpus).
create table public.leads (
  id bigint generated always as identity primary key,
  email text not null,
  user_id uuid
);
alter table public.leads enable row level security;
create function public.capture_lead(p_email text) returns void
  language plpgsql security definer set search_path = public
as $$
begin
  insert into leads (email) values (p_email);
end;
$$;
