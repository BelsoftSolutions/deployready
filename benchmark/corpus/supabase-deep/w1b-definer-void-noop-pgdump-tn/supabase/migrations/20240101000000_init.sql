-- DeployReady benchmark: synthetic Supabase migration (w1b).
CREATE OR REPLACE FUNCTION "public"."touch_cache"() RETURNS "void"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO ''
    AS $$
begin
  perform pg_sleep(0);
end;
$$;
