Deno.serve(async (_req) => {
  const r = await fetch('https://feeds.example.com/refresh', { method: 'POST', headers: { 'x-client-secret': Deno.env.get('FEED_CLIENT_SECRET')! } });
  const j = await r.json();
  return new Response(JSON.stringify({ message: 'token refreshed upstream', ok: j.ok }));
});
