import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
import { verifyWebhook } from 'npm:@clerk/backend/webhooks';
Deno.serve(async (req) => {
  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const evt = await verifyWebhook(req);
  await supabase.from('profiles').upsert({ id: evt.data.id });
  return new Response('ok');
});
