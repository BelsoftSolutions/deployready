import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
Deno.serve(async (req) => {
  const { data: { user } } = await admin.auth.getUser((req.headers.get('Authorization') ?? '').replace('Bearer ', ''));
  if (!user) return new Response('no', { status: 401 });
  const body = await req.json();
  const r = await fetch(`${Deno.env.get('SUPABASE_URL')}/functions/v1/analyze`, { method: 'POST', headers: { apikey: Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')! }, body: JSON.stringify(body) });
  return new Response(await r.text());
});
