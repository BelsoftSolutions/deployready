import { serve } from "https://deno.land/std/http/server.ts";

serve(async (_req) => {
  const clientSecret = Deno.env.get("CLOUD_CLIENT_SECRET");
  return new Response(JSON.stringify({
    CLOUD_CLIENT_SECRET: clientSecret ? `${clientSecret.substring(0, 8)}...` : "MISSING",
  }));
});
