-- DeployReady benchmark: synthetic Supabase migration (w1b).
CREATE TABLE IF NOT EXISTS "public"."audit_entries" (
    "id" bigint NOT NULL,
    "note" "text"
);
CREATE OR REPLACE FUNCTION "public"."purge_entries"() RETURNS "void"
    LANGUAGE "plpgsql" SECURITY DEFINER
    SET "search_path" TO ''
    AS $$
begin
  delete from public.audit_entries;
end;
$$;
