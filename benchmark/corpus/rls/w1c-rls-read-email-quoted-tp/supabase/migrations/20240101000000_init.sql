CREATE TABLE "public"."leads" ("id" bigint NOT NULL, "email" text, "phone" text);
ALTER TABLE "public"."leads" ENABLE ROW LEVEL SECURITY;
CREATE POLICY "read all" ON "public"."leads" FOR SELECT USING (true);
