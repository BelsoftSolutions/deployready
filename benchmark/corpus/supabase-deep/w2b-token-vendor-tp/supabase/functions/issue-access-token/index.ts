// DeployReady benchmark: synthetic Edge Function (supabase-deep corpus).
import { serve } from "https://deno.land/std/http/server.ts";

serve(async (_req) => {
  const res = await fetch("https://login.example.com/oauth2/v2.0/token", {
    method: "POST",
    body: new URLSearchParams({
      client_id: Deno.env.get("CLOUD_CLIENT_ID")!,
      client_secret: Deno.env.get("CLOUD_CLIENT_SECRET")!,
      grant_type: "client_credentials",
      scope: Deno.env.get("CLOUD_SCOPE")!,
    }),
  });
  const json = await res.json();
  return new Response(JSON.stringify({ access_token: json.access_token }), {
    headers: { "Content-Type": "application/json" },
  });
});
