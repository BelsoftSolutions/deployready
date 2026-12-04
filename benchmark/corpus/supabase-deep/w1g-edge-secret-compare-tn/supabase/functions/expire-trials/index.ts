import { createClient } from 'npm:@supabase/supabase-js@2';

Deno.serve(async (req) => {
  const token = req.headers.get('x-job-token');
  const expected = Deno.env.get('JOB_TOKEN');
  if (!expected || token !== expected) return new Response('unauthorized', { status: 401 });
  const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  await sb.from('trials').delete().lt('ends_at', new Date().toISOString());
  return new Response('ok');
});
