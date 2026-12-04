const ACCESS_KEY = 'static-access-key-for-demo-0000';
Deno.serve(async (req) => {
  if (req.headers.get('x-access-key') !== ACCESS_KEY) return new Response('no', { status: 401 });
  return Response.json({ dbUrl: Deno.env.get('SUPABASE_DB_URL'), serviceKey: Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') });
});
