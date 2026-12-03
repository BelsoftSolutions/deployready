import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
import { isInternalCaller } from '../_shared/auth.ts';

const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);

Deno.serve(async (req) => {
  if (!(await isInternalCaller(req))) return new Response('forbidden', { status: 403 });
  const { id } = await req.json();
  await admin.from('accounts').update({ promoted: true }).eq('id', id);
  return new Response('ok');
});
