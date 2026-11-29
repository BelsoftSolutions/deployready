-- DeployReady benchmark: synthetic Supabase migration (rls corpus).
create table public.contact_messages (
  id bigint generated always as identity primary key,
  user_id uuid,
  email text not null,
  body text not null
);
alter table public.contact_messages enable row level security;
create policy "anyone can send" on public.contact_messages for insert to anon, authenticated with check (true);
