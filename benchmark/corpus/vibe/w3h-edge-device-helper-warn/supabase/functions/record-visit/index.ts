import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
import { readDevice } from '../_shared/device.ts';
const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
Deno.serve(async (req) => {
  const device = await readDevice(req);
  const b = await req.json();
  await admin.from('visits').insert({ device_id: device?.id, path: b.path });
  return new Response('ok');
});
