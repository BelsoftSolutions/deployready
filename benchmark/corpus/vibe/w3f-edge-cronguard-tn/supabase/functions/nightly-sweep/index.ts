import { isAuthorizedCronCall } from '../_shared/guards.ts';
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
Deno.serve(async (req) => {
  if (!isAuthorizedCronCall(req)) return new Response('forbidden', { status: 403 });
  await sb.from('orders').delete().eq('status', 'abandoned');
  return new Response('ok');
});
