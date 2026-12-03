// DeployReady benchmark: synthetic Edge Function (supabase-deep corpus).
import { serve } from "https://deno.land/std/http/server.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

serve(async (_req) => {
  const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  await admin.from("usage_rollups").delete().lt("day", new Date(Date.now() - 30 * 864e5).toISOString());
  await admin.from("accounts").update({ credits: 0 }).eq("plan", "trial");
  return new Response("done");
});
