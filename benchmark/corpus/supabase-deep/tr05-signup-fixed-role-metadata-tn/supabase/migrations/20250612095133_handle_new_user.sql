create table if not exists public.users (
  id uuid primary key references auth.users (id) on delete cascade,
  username text,
  subscription_tier text not null default 'free',
  role text not null default 'user',
  timezone text not null default 'UTC'
);
alter table public.users enable row level security;
create policy "own row" on public.users for select using (auth.uid() = id);

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.users (id, username, subscription_tier, role, timezone)
  values (
    new.id,
    coalesce(new.raw_user_meta_data->>'username', split_part(new.email, '@', 1)),
    'free',
    'user',
    coalesce(new.raw_user_meta_data->>'timezone', 'UTC')
  );
  return new;
end;
$$;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();
