// DeployReady benchmark: synthetic Edge Function (w1b).
import { createClient } from 'npm:@supabase/supabase-js@2';

Deno.serve(async () => {
  const c = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!);
  const { data } = await c.from('plans').select('*');
  return new Response(JSON.stringify(data));
});
