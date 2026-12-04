import { scanFiles, byRule } from './w2-helpers';
import type { Finding } from '../src/types';
import { serverActionJs } from '../src/analysis/web/serverAction';
import { analyzeJs } from '../src/analysis/payments/js';

jest.setTimeout(60000);

const sevs = (f: Finding[], rule: string): string[] => byRule(f, rule).map((x) => x.severity);
const HEAD = "import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';\n";
const CORS = "const corsHeaders = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type' };\n";
const files = (name: string, src: string, toml = ''): Record<string, string> => ({ [`supabase/functions/${name}/index.ts`]: src, ...(toml ? { 'supabase/config.toml': toml } : {}) });

describe('w3l item 1: edge functions that never check the caller', () => {
  const proxy = `${CORS}Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response(null, { headers: corsHeaders });
  const { prompt, image } = await req.json();
  const key = Deno.env.get('IMAGE_AI_API_KEY');
  const r = await fetch('https://api.openai.com/v1/images/edits', { method: 'POST', headers: { Authorization: \`Bearer \${key}\`, 'Content-Type': 'application/json' }, body: JSON.stringify({ prompt, image }) });
  return new Response(await r.text(), { headers: { ...corsHeaders, 'Content-Type': 'application/json' } });
});
`;
  const priced = `${HEAD}${CORS}Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const { symbol } = await req.json();
  const { data: rows } = await supabase.from('prices').select('*').eq('symbol', symbol);
  const ai = await fetch('https://api.anthropic.com/v1/messages', { method: 'POST', headers: { 'x-api-key': Deno.env.get('LLM_API_KEY')!, 'content-type': 'application/json' }, body: JSON.stringify({ model: 'm', messages: [{ role: 'user', content: JSON.stringify(rows) }] }) });
  const out = await ai.json();
  await supabase.from('predictions').insert({ symbol, text: out.content });
  return new Response(JSON.stringify(out), { headers: corsHeaders });
});
`;
  const sync = `${HEAD}${CORS}Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response('ok', { headers: corsHeaders });
  const { userId } = await req.json();
  const supabase = createClient(Deno.env.get('SUPABASE_URL') ?? '', Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '');
  const { data: tokens } = await supabase.from('calendar_tokens').select('*').eq('user_id', userId).single();
  const events = await fetch('https://cal.example.com/v1/events', { headers: { Authorization: \`Bearer \${tokens.access_token}\` } }).then((r) => r.json());
  await supabase.from('events').upsert(events.items.map((e: any) => ({ user_id: userId, ...e })));
  return new Response(JSON.stringify({ ok: true }), { headers: corsHeaders });
});
`;
  it.each([
    ['AI proxy with env key and verify_jwt=false', 'upscale-image', proxy, '[functions.upscale-image]\nverify_jwt = false\n'],
    ['AI proxy, default verify_jwt', 'upscale-image', proxy, ''],
    ['service role + AI key, price prediction', 'predict-price', priced, ''],
    ['service role, client userId', 'sync-calendar', sync, ''],
  ])('critical: %s', async (_n, name, src, toml) => {
    const f = await scanFiles(files(name, src, toml));
    expect(sevs(f, 'edge-function-no-auth')).toEqual(['critical']);
  });
});

describe('w3l item 1b: one app with many open Edge Functions lists every one of them', () => {
  const open = (i: number): string => `${HEAD}Deno.serve(async (req) => {
  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const { rowId } = await req.json();
  await supabase.from('items').update({ n: ${i} }).eq('id', rowId);
  return new Response('ok');
});
`;
  it('keeps all nine criticals (no "more findings of the same kind" grouping)', async () => {
    const fx: Record<string, string> = {};
    for (let i = 0; i < 9; i++) fx[`supabase/functions/fn-${i}/index.ts`] = open(i);
    const f = await scanFiles(fx);
    expect(byRule(f, 'edge-function-no-auth').filter((x) => x.severity === 'critical' && !x.note)).toHaveLength(9);
    expect(byRule(f, 'edge-function-no-auth').filter((x) => x.note)).toEqual([]);
  });
});

describe('w3l item 2: hashes and public identifiers are not secrets', () => {
  const rule = async (name: string) => byRule(await scanFiles({ 'src/gate.tsx': `const h = import.meta.env.${name};\nexport const ok = (x: string) => hash(x) === h;\n` }), 'next-public-secret').length;
  it.each(['VITE_SITE_PASSWORD_HASH', 'VITE_ADMIN_PASSWORD_HASHED', 'NEXT_PUBLIC_PASSCODE_HASH', 'VITE_GOOGLE_CLIENT_ID', 'VITE_SITE_KEY', 'VITE_SUPABASE_ANON_KEY', 'VITE_STRIPE_PUBLISHABLE_KEY', 'VITE_VAPID_PUBLIC_KEY'])('not flagged: %s', async (n) => {
    expect(await rule(n)).toBe(0);
  });
  it.each(['VITE_DEMO_ADMIN_PASSWORD', 'VITE_STUDENT_PASSWORD', 'VITE_OPENAI_API_KEY', 'NEXT_PUBLIC_STRIPE_SECRET_KEY'])('still flagged: %s', async (n) => {
    expect(await rule(n)).toBe(1);
  });
});

describe('w3l item 3a: server-action identity helpers', () => {
  const run = (src: string) => serverActionJs('src/actions.ts', src).map((f) => `${f.rule}:${f.severity}`);
  it.each([
    ['getIdentity()', "'use server'\nexport async function save(id: string) { const me = await getIdentity(); if (!me) redirect('/x'); await db.update(t).set({ a: 1 }).where(eq(t.id, id)) }"],
    ['getIdentity member call', "'use server'\nexport async function save(id: string) { const me = await session.getIdentity(); if (!me) return; await db.update(t).set({ a: 1 }).where(eq(t.id, id)) }"],
    ['getAccountContext', "'use server'\nexport async function save(id: string) { const a = await getAccountContext(); await db.delete(t).where(eq(t.id, id)) }"],
  ])('not flagged: %s', (_n, src) => expect(run(src)).toEqual([]));
  it('still flagged without any identity call', () => {
    expect(run("'use server'\nexport async function save(id: string) { const rows = await getItems(); await db.delete(t).where(eq(t.id, id)) }")).toEqual(['server-action-no-auth:warning']);
  });
});

describe('w3l item 3b: payment-entitlement-on-redirect needs a payment flow', () => {
  const ent = (src: string) => analyzeJs('supabase/functions/run/index.ts', src).filter((h) => h.rule === 'payment-entitlement-on-redirect').length;
  const ai = `Deno.serve(async (req) => {
  const { sessionId } = await req.json();
  const r = await fetch('https://ai.example.com/v1/chat', { method: 'POST' });
  if (r.status === 402) return new Response(JSON.stringify({ error: 'payment required' }), { status: 402 });
  await supabase.from('sessions').insert({ session_id: sessionId, status: 'active' });
  return new Response('ok');
});`;
  it('an AI "payment required" error string is not a checkout', () => expect(ent(ai)).toBe(0));
  it('a real success-page grant still fires', () => {
    const src = `import Stripe from 'stripe';\nconst stripe = new Stripe(process.env.K!);\nexport async function GET(req: Request) {\n  const sid = new URL(req.url).searchParams.get('session_id');\n  await supabase.from('profiles').update({ is_premium: true }).eq('stripe_session', sid);\n  return Response.redirect('/ok');\n}`;
    expect(analyzeJs('app/success/route.ts', src).filter((h) => h.rule === 'payment-entitlement-on-redirect')).toHaveLength(1);
  });
});

describe('w3l item 3c: design tokens are not secrets', () => {
  const tok = async (file: string, line: string) => byRule(await scanFiles({ [file]: line }), 'possible-hardcoded-secret').length;
  it('tailwind colour named token', async () => expect(await tok('tailwind.config.ts', 'export default { theme: { extend: { colors: {\n  token: "hsl(var(--token))",\n  secret: "#334155",\n} } } };\n')).toBe(0));
  it('css value in a theme module', async () => expect(await tok('src/theme.ts', 'export const colors = {\n  token: "var(--token-color)",\n  password: "#aabbcc",\n};\n')).toBe(0));
  it('a real secret-named literal still warns', async () => expect(await tok('src/config.ts', 'export const cfg = {\n  password: "hunter2hunter2xx",\n};\n')).toBeGreaterThan(0));
});
