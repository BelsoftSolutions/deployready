// DeployReady benchmark: synthetic Edge Function (w1b).
import { createClient } from 'npm:@supabase/supabase-js@2';

const hits = new Map<string, number>();
Deno.serve(async (req) => {
  const ip = req.headers.get('x-forwarded-for') ?? 'x';
  hits.set(ip, (hits.get(ip) ?? 0) + 1);
  if ((hits.get(ip) ?? 0) > 10) return new Response('Too many requests', { status: 429 }); // rate limit
  const { code } = await req.json();
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const { data } = await admin.from('coupons').select('percent_off').eq('code', code).maybeSingle();
  return new Response(JSON.stringify({ valid: !!data }));
});
