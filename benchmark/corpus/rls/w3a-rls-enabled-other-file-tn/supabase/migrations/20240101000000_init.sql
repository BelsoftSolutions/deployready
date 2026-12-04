create table public.weight_goals (id uuid primary key default gen_random_uuid(), user_id uuid references auth.users, target numeric);
