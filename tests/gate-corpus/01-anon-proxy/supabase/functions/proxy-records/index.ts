import { serve } from "https://deno.land/std/http/server.ts";

serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: { "Access-Control-Allow-Origin": "*" } });
  const token = Deno.env.get("UPSTREAM_API_TOKEN");
  const body = await req.json();
  const upstream = await fetch(`${Deno.env.get("UPSTREAM_API_URL")}/records`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return new Response(await upstream.text(), { status: upstream.status });
});
