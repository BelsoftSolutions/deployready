create table public.profiles (id uuid primary key, user_id uuid not null, role text default 'user');
