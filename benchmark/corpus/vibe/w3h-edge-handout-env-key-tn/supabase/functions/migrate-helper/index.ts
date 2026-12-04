Deno.serve(async (req) => {
  if (req.headers.get('x-access-key') !== Deno.env.get('MIGRATE_ACCESS_KEY')) return new Response('no', { status: 401 });
  return Response.json({ configured: Boolean(Deno.env.get('SUPABASE_DB_URL')) });
});
