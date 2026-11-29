import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const admin = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);

Deno.serve(async (req) => {
  const url = new URL(req.url);
  const code = url.searchParams.get("code");
  const state = url.searchParams.get("state");
  if (!code || !state) return new Response("missing code", { status: 400 });
  const { data: pending } = await admin.from("oauth_states").select("user_id").eq("state", state).single();
  if (!pending) return new Response("bad state", { status: 400 });
  await admin.from("github_connections").upsert({ user_id: pending.user_id, code });
  return Response.redirect(`${Deno.env.get("SITE_URL")}/settings`, 302);
});
