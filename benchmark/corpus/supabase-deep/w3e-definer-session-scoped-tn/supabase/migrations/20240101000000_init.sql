create table public.grades (id bigint primary key, student_id uuid, score int, notes text);
alter table public.grades enable row level security;
create policy own_grades on public.grades for select using (student_id = auth.uid());
create function public.get_my_student_id() returns uuid language sql stable as $$ select auth.uid() $$;
create function public.my_grades() returns setof public.grades language sql security definer set search_path = public as $$ select * from public.grades where student_id = public.get_my_student_id() $$;
