CREATE TABLE IF NOT EXISTS "public"."market_data_cache" (
    "id" "uuid" DEFAULT "gen_random_uuid"() NOT NULL,
    "user_id" "uuid" NOT NULL,
    "ticker" "text" NOT NULL,
    "payload" "jsonb"
);
ALTER TABLE "public"."market_data_cache" ENABLE ROW LEVEL SECURITY;
CREATE POLICY "own rows" ON "public"."market_data_cache" FOR SELECT TO "authenticated" USING (("user_id" = "auth"."uid"()));

CREATE OR REPLACE VIEW "public"."market_cache_status" WITH ("security_invoker"='true') AS
 SELECT "ticker", "user_id"
   FROM "public"."market_data_cache";
