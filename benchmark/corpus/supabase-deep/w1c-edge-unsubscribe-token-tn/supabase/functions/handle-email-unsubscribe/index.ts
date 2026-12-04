import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
Deno.serve(async (req) => {
  const token = new URL(req.url).searchParams.get('token');
  const { data } = await admin.from('unsubscribe_tokens').select('*').eq('token', token).single();
  if (!data) return new Response('invalid', { status: 404 });
  await admin.from('unsubscribe_tokens').update({ used_at: new Date() }).eq('token', token);
  return new Response('ok');
});
