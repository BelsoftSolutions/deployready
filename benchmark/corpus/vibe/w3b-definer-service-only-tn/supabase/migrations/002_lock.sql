revoke all on function public.bump_stock(uuid) from public, anon, authenticated;
grant execute on function public.bump_stock(uuid) to service_role;
