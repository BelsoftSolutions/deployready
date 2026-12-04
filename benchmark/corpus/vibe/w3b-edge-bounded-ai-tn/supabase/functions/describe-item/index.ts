import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
Deno.serve(async (req) => {
  const ip = req.headers.get('x-forwarded-for') ?? 'unknown';
  await assertRateLimit(ip);
  const { text } = await req.json();
  if (typeof text !== 'string' || text.length > 400) return new Response('bad input', { status: 400 });
  const r = await fetch('https://api.openai.com/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer ' + Deno.env.get('OPENAI_API_KEY') }, body: JSON.stringify({ messages: [{ role: 'user', content: text }] }) });
  return new Response(await r.text());
});
