create table public.articles (id uuid primary key, owner_id uuid not null, body text);
alter table public.articles enable row level security;
create policy own on public.articles for select to authenticated using (owner_id = auth.uid());
create function public.is_article_owner(a uuid) returns boolean language sql security invoker set search_path = public as $$ select exists (select 1 from articles where id = a and owner_id = auth.uid()) $$;
create function public.read_article(a uuid) returns setof public.articles language plpgsql security definer set search_path = public as $$
begin
  if not public.is_article_owner(a) then raise exception 'not authorized'; end if;
  return query select * from articles where id = a;
end $$;
