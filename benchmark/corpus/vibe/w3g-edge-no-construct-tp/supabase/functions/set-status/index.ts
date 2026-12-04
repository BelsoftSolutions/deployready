import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
Deno.serve(async (req) => {
  const { orderId } = await req.json();
  await admin.from('orders').update({ status: 'shipped' }).eq('id', orderId);
  return new Response('ok');
});
