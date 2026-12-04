import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
async function sha256(s: string) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
Deno.serve(async (req) => {
  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const apiKey = req.headers.get('X-API-Key');
  if (!apiKey) return new Response('missing key', { status: 401 });
  const keyHash = await sha256(apiKey);
  const { data: key } = await supabase.from('integration_keys').select('id, org_id').eq('key_hash', keyHash).maybeSingle();
  if (!key) return new Response('invalid key', { status: 401 });
  const body = await req.json();
  await supabase.from('events').insert({ org_id: key.org_id, payload: body });
  return new Response(JSON.stringify({ ok: true }));
});
