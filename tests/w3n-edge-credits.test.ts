import { edgeAuthVerdict } from '../src/analysis/vuln/edgeAuth';

describe('edge function credits write', () => {
  it('critical for a public-sounding function that adds credits for a client-supplied profile id', () => {
    const src = "import { createClient } from '@supabase/supabase-js';\nconst supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\nDeno.serve(async (req) => {\n  const { profile_id, credits } = await req.json();\n  await supabase.from('profiles').update({ credits }).eq('id', profile_id);\n  return new Response('ok');\n});\n";
    expect(edgeAuthVerdict('credits-grant', src)?.severity).toBe('critical');
  });
  it('not critical when the caller is verified', () => {
    const src = "import { createClient } from '@supabase/supabase-js';\nconst supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\nDeno.serve(async (req) => {\n  const { data: { user } } = await supabase.auth.getUser(req.headers.get('Authorization')!.replace('Bearer ', ''));\n  const { credits } = await req.json();\n  await supabase.from('profiles').update({ credits }).eq('id', user!.id);\n  return new Response('ok');\n});\n";
    expect(edgeAuthVerdict('credits-grant', src)).toBeNull();
  });
});
