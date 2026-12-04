import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
Deno.serve(async (req) => {
  const state = new URL(req.url).searchParams.get('state');
  await admin.from('oauth_states').delete().eq('state', state);
  return new Response('ok');
});
