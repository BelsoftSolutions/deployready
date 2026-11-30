// DeployReady benchmark: synthetic Edge Function (w1b).
import { createClient } from 'npm:@supabase/supabase-js@2';

Deno.serve(async (req) => {
  const { docId } = await req.json();
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const { data } = await admin.from('documents').select('body').eq('id', docId).single();
  const out = await fetch('https://llm.example.com/v1/summarize', { method: 'POST', body: data.body });
  await admin.from('documents').update({ summary: await out.text() }).eq('id', docId);
  return new Response('ok');
});
