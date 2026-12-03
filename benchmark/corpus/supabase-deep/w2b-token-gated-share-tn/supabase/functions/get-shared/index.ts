// DeployReady benchmark: synthetic Edge Function (supabase-deep corpus).
import { serve } from "https://deno.land/std/http/server.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const adminClient = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
const TOKEN_RE = /^[A-Za-z0-9_-]{20,80}$/;

function isExpired(at: string | null): boolean {
  return !!at && new Date(at).getTime() < Date.now();
}

serve(async (req) => {
  const { token } = await req.json();
  if (!token || !TOKEN_RE.test(token)) {
    return new Response(JSON.stringify({ error: "Invalid token" }), { status: 404 });
  }
  const { data: link } = await adminClient
    .from("share_links")
    .select("id, resource_id, expires_at, revoked_at")
    .eq("token", token)
    .maybeSingle();
  if (!link || link.revoked_at) {
    return new Response(JSON.stringify({ error: "Invalid token" }), { status: 404 });
  }
  if (isExpired(link.expires_at)) {
    return new Response(JSON.stringify({ error: "Link expired" }), { status: 404 });
  }
  const { data: resource } = await adminClient.from("resources").select("*").eq("id", link.resource_id).single();
  return new Response(JSON.stringify(resource));
});
