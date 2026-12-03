import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
Deno.serve(async (req) => {
  const got = req.headers.get('x-ingest-secret');
  const { data: expected } = await admin.rpc('vault_get_secret', { name: 'ingest' });
  if (!got || got !== expected) return new Response('unauthorized', { status: 401 });
  const { title } = await req.json();
  await admin.from('posts').insert({ title });
  return new Response('ok');
});
