-- DeployReady benchmark: synthetic Supabase migration (w1b).
CREATE TABLE IF NOT EXISTS "public"."jobs" (
    "id" bigint NOT NULL,
    "title" "text",
    "company_name" "text",
    "apply_url" "text"
);
ALTER TABLE "public"."jobs" ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Anyone can view jobs" ON "public"."jobs" FOR SELECT USING (true);
