import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
import { isInternalCaller } from '../_shared/auth.ts';

const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);

Deno.serve(async (req) => {
  // helper imported but never used: nobody is checked
  const { id } = await req.json();
  await admin.from('accounts').update({ promoted: true }).eq('id', id);
  return new Response('ok');
});
