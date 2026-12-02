import { edgeFunctionNoAuth, supabaseFilterInjection } from '../src/analysis/vuln/edgeFn';
import { idorServerActions } from '../src/analysis/vuln/idorAction';

const F = 'supabase/functions/thing/index.ts';
const head = `import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';\n`;

describe('edge-function-no-auth (file level)', () => {
  it('flags a service-role write with no caller check as critical and mentions CORS *', () => {
    const src = `${head}const cors = { 'Access-Control-Allow-Origin': '*' };\nDeno.serve(async (req) => { const a = createClient(Deno.env.get('U')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!); const { id } = await req.json(); await a.from('t').update({ x: 1 }).eq('id', id); return new Response('ok', { headers: cors }); });`;
    const f = edgeFunctionNoAuth(F, src);
    expect(f.map((x) => x.severity)).toEqual(['critical']);
    expect(f[0]!.description).toMatch(/CORS/);
  });
  it('reads only: warning; public-looking name: info', () => {
    const src = `${head}Deno.serve(async (req) => { const a = createClient(u, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!); const { data } = await a.from('t').select('*'); return Response.json(data); });`;
    expect(edgeFunctionNoAuth(F, src).map((x) => x.severity)).toEqual(['warning']);
    expect(edgeFunctionNoAuth('supabase/functions/stripe-webhook-x/index.ts', src.replace('select', 'select')).map((x) => x.severity)).toEqual(['info']);
  });
  it.each([
    ['getUser', `${head}Deno.serve(async (req) => { const c = createClient(u, k, { global: { headers: { Authorization: req.headers.get('Authorization')! } } }); const { data: { user } } = await c.auth.getUser(); const a = createClient(u, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!); await a.from('t').insert({ uid: user!.id }); return new Response('ok'); });`],
    ['webhook signature', `${head}Deno.serve(async (req) => { const ev = await stripe.webhooks.constructEventAsync(await req.text(), sig, sec); const a = createClient(u, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!); await a.from('t').insert({}); return new Response('ok'); });`],
    ['no service-role client', `${head}Deno.serve(async (req) => { const a = createClient(u, Deno.env.get('SUPABASE_ANON_KEY')!); await a.from('t').insert({}); return new Response('ok'); });`],
  ])('stays quiet: %s', (_n, src) => {
    expect(edgeFunctionNoAuth(F, src)).toEqual([]);
  });
  it('ignores _shared and non-function files', () => {
    expect(edgeFunctionNoAuth('supabase/functions/_shared/cors.ts', `${head}Deno.serve(() => createClient(u, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!));`)).toEqual([]);
    expect(edgeFunctionNoAuth('src/index.ts', `${head}Deno.serve(() => createClient(u, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!));`)).toEqual([]);
  });
});

describe('supabase-filter-injection', () => {
  it('flags a request-chosen table on the service-role client as critical', () => {
    const src = `${head}Deno.serve(async (req) => { const supabase = createClient(u, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!); const { table } = await req.json(); const { data } = await supabase.from(table).select('*'); return Response.json(data); });`;
    expect(supabaseFilterInjection(F, src).map((f) => f.severity)).toEqual(['critical']);
  });
  it('flags a request-built .or() filter as warning on a user client', () => {
    const src = `${head}Deno.serve(async (req) => { const supabase = createClient(u, k); const { q } = await req.json(); const { data } = await supabase.from('posts').select('*').or(\`title.ilike.%\${q}%,body.ilike.%\${q}%\`); return Response.json(data); });`;
    expect(supabaseFilterInjection(F, src).map((f) => f.severity)).toEqual(['warning']);
  });
  it('stays quiet for fixed tables and allowlisted names', () => {
    const fixed = `${head}Deno.serve(async (req) => { const supabase = createClient(u, k); const { id } = await req.json(); await supabase.from('posts').select('*').eq('id', id); return new Response(''); });`;
    expect(supabaseFilterInjection(F, fixed)).toEqual([]);
    const allow = `${head}Deno.serve(async (req) => { const supabase = createClient(u, k); const { t } = await req.json(); if (!['a','b'].includes(t)) return new Response('', { status: 400 }); await supabase.from(t).select('*'); return new Response(''); });`;
    expect(supabaseFilterInjection(F, allow)).toEqual([]);
  });
});

describe('idor in server actions', () => {
  const types = new Map([['lib/t.ts', 'export type Order = { id: string; userId: string };']]);
  const run = (code: string, extra = types) => idorServerActions(new Map([...extra, ['app/actions.ts', code]])).map((f) => `${f.rule}:${f.severity}`);
  const pre = `'use server';\nimport { auth } from '@/auth';\nimport { prisma } from '@/db';\n`;
  it('critical: delete of a sensitive table by caller id only', () => {
    expect(run(`${pre}export async function cancel(orderId: string) { const s = await auth(); if (!s) throw new Error('x'); await prisma.order.delete({ where: { id: orderId } }); }`)).toEqual(['idor-missing-ownership-check:critical']);
  });
  it('warning: read of a non-sensitive table, id from formData', () => {
    expect(run(`${pre}export async function open(formData: FormData) { const s = await auth(); if (!s) throw new Error('x'); const id = formData.get('id') as string; return prisma.note.findUnique({ where: { id } }); }`)).toEqual(['idor-missing-ownership-check:warning']);
  });
  it.each([
    ['owner in the where', `${pre}export async function cancel(orderId: string) { const s = await auth(); await prisma.order.deleteMany({ where: { id: orderId, userId: s!.user.id } }); }`],
    ['ownership checked after load', `${pre}export async function cancel(orderId: string) { const s = await auth(); const o = await prisma.order.findUnique({ where: { id: orderId } }); if (o?.userId !== s?.user.id) throw new Error('no'); }`],
    ['no auth in the action (other rule)', `${pre}export async function cancel(orderId: string) { await prisma.order.delete({ where: { id: orderId } }); }`],
    ['admin role check', `${pre}export async function cancel(orderId: string) { const s = await auth(); if (s?.user.role !== 'admin') throw new Error('no'); await prisma.order.delete({ where: { id: orderId } }); }`],
  ])('stays quiet: %s', (_n, code) => {
    expect(run(code)).toEqual([]);
  });
  it('stays quiet when the project has no ownership model', () => {
    expect(run(`${pre}export async function cancel(orderId: string) { const s = await auth(); await prisma.order.delete({ where: { id: orderId } }); }`, new Map())).toEqual([]);
  });
});

describe('edge-function-no-auth: custom header checks', () => {
  it('stays quiet when the function compares the Authorization header itself', () => {
    const src = `${head}Deno.serve(async (req) => { const h = req.headers.get('authorization'); if (h !== 'Bearer ' + Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')) return new Response('no', { status: 401 }); const a = createClient(u, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!); await a.from('t').insert({}); return new Response('ok'); });`;
    expect(edgeFunctionNoAuth(F, src)).toEqual([]);
  });
  it('background-job names without a caller check are critical when they write (cron must carry a secret header)', () => {
    const src = `${head}Deno.serve(async () => { const a = createClient(u, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!); await a.from('t').update({ x: 1 }).eq('y', 1); return new Response('ok'); });`;
    expect(edgeFunctionNoAuth('supabase/functions/process-queue/index.ts', src).map((f) => f.severity)).toEqual(['critical']);
  });
});
