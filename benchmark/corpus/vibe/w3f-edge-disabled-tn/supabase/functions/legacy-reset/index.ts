import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
Deno.serve(async (req) => {
  return new Response(JSON.stringify({ error: 'This function is disabled' }), { status: 410 });
  const { id } = await req.json();
  await sb.from('orders').delete().eq('id', id);
});
