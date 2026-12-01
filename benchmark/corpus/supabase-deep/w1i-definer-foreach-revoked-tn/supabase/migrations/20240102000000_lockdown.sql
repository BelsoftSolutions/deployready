do $$
declare fn text;
begin
  foreach fn in array array['public.billing_list(uuid)'] loop
    execute format('revoke all on function %s from public, anon, authenticated', fn);
  end loop;
end $$;
