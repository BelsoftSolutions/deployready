-- DeployReady benchmark: synthetic Supabase migration (w1b).
CREATE TABLE IF NOT EXISTS "public"."orders" (
    "id" bigint NOT NULL,
    "email" "text",
    "total_cents" integer
);
ALTER TABLE "public"."orders" ENABLE ROW LEVEL SECURITY;
CREATE POLICY "public orders" ON "public"."orders" FOR SELECT USING (true);
