-- DeployReady benchmark: synthetic Supabase migration (w1b).
CREATE TABLE IF NOT EXISTS "public"."bookmarks" (
    "id" bigint NOT NULL,
    "user_id" "uuid" NOT NULL,
    "url" "text"
);
ALTER TABLE "public"."bookmarks" ENABLE ROW LEVEL SECURITY;
CREATE POLICY "public bookmarks" ON "public"."bookmarks" USING (true) WITH CHECK (true);
