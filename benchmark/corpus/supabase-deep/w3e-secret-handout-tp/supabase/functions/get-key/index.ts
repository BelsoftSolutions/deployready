import { createClient } from 'npm:@supabase/supabase-js@2';
Deno.serve(async (req) => {
  const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!, { global: { headers: { Authorization: req.headers.get('Authorization')! } } });
  const { data: { user } } = await sb.auth.getUser();
  if (!user) return new Response('no', { status: 401 });
  const apiKey = Deno.env.get('OPENAI_API_KEY');
  return new Response(JSON.stringify({ key: apiKey }), { headers: { 'Content-Type': 'application/json' } });
});
