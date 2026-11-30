CREATE TABLE "public"."job_posting" ("id" bigint NOT NULL, "user_id" uuid, "title" text, "company_id" bigint);
ALTER TABLE "public"."job_posting" ENABLE ROW LEVEL SECURITY;
CREATE POLICY "Enable read access for all users" ON "public"."job_posting" FOR SELECT USING (true);
