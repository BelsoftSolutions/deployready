import { serve } from 'https://deno.land/std/http/server.ts';
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

serve(async (req) => {
  const { devisId } = await req.json();
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!, { auth: { persistSession: false, autoRefreshToken: false } });
  const { data } = await admin.from('devis').select('*').eq('id', devisId).single();
  await admin.from('devis').update({ generated: true }).eq('id', devisId);
  return new Response(JSON.stringify({ ok: true, data }));
});
