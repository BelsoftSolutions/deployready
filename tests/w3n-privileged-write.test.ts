import { privilegedColumnWrite } from '../src/analysis/vuln/routeDestructive';
import { unauthenticatedRoutes } from '../src/analysis/routeAuth';
import type { Route } from '../src/types';

const yes = (s: string): boolean => privilegedColumnWrite(s) !== null;

describe('unauthenticated privileged-column write keyed by a client id', () => {
  it('flags a supabase service-role credits update keyed by body.user_id', () => {
    expect(yes("const supabaseAdmin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);\nexport async function POST(req: Request) {\n  const { user_id, amount } = await req.json();\n  await supabaseAdmin.from('profiles').update({ credits: amount }).eq('id', user_id);\n  return Response.json({ ok: true });\n}\n")).toBe(true);
  });
  it('flags an rpc that increments credits for a profile_id from the body', () => {
    expect(yes("const supabaseAdmin = createClient(u, process.env.SUPABASE_SERVICE_ROLE_KEY);\nDeno.serve(async (req) => {\n  const body = await req.json();\n  await supabaseAdmin.rpc('increment_credits', { profile_id: body.profile_id, amount: 10 });\n  return new Response('ok');\n});\n")).toBe(true);
  });
  it('flags a prisma balance decrement keyed by a query-string id', () => {
    expect(yes("export async function POST(req: Request) {\n  const id = new URL(req.url).searchParams.get('account_id');\n  await prisma.account.update({ where: { id }, data: { balance: { decrement: 5 } } });\n  return Response.json({});\n}\n".replace("new URL(req.url).searchParams.get('account_id')", "req.nextUrl.searchParams.get('account_id')"))).toBe(true);
  });
  it('is not flagged when the caller is checked', () => {
    expect(yes("const supabaseAdmin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);\nexport async function POST(req: Request) {\n  const { data: { user } } = await supabase.auth.getUser();\n  const { amount } = await req.json();\n  await supabaseAdmin.from('profiles').update({ credits: amount }).eq('id', user.id);\n}\n")).toBe(false);
  });
  it('is not flagged for a non-privileged column or a server-derived id', () => {
    expect(yes("const supabaseAdmin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);\nexport async function POST(req: Request) {\n  const { user_id, nickname } = await req.json();\n  await supabaseAdmin.from('profiles').update({ nickname }).eq('id', user_id);\n}\n")).toBe(false);
    expect(yes("const supabaseAdmin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);\nexport async function POST(req: Request) {\n  const { amount } = await req.json();\n  await supabaseAdmin.from('profiles').update({ credits: amount }).eq('id', process.env.OWNER_ID);\n}\n")).toBe(false);
  });
  it('is not flagged for the anon client (Row-Level Security applies)', () => {
    expect(yes("const supabase = createClient(url, process.env.SUPABASE_ANON_KEY!);\nexport async function POST(req: Request) {\n  const { user_id, amount } = await req.json();\n  await supabase.from('profiles').update({ credits: amount }).eq('id', user_id);\n}\n")).toBe(false);
  });
  it('makes the route critical', () => {
    const src = "const supabaseAdmin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);\nexport async function POST(req: Request) {\n  const { user_id, amount } = await req.json();\n  await supabaseAdmin.from('profiles').update({ credits: amount }).eq('id', user_id);\n}\n";
    const route = { method: 'POST', path: '/api/credits/add', file: 'app/api/credits/add/route.ts', guarded: false } as Route;
    const out = unauthenticatedRoutes([route], new Map([['app/api/credits/add/route.ts', src], ['lib/a.ts', "import jwt from 'jsonwebtoken'; export const t = jwt.decode;"]]));
    expect(out.map((x) => x.severity)).toEqual(['critical']);
  });
});

describe('privileged write wiring', () => {
  it('express + prisma route is critical; the same route behind a session check is not', () => {
    const open = "import express from 'express';\nconst app = express();\napp.post('/api/credits/grant', async (req, res) => {\n  const { account_id, amount } = req.body;\n  await prisma.account.update({ where: { id: account_id }, data: { credits: { increment: amount } } });\n  res.json({ ok: true });\n});\n";
    const route = { method: 'POST', path: '/api/credits/grant', file: 'server/index.ts', line: 3, guarded: false } as Route;
    const model = ['lib/a.ts', "import jwt from 'jsonwebtoken'; export const t = jwt.decode;"] as const;
    expect(unauthenticatedRoutes([route], new Map([['server/index.ts', open], model])).map((x) => x.severity)).toEqual(['critical']);
    const guarded = open.replace('const { account_id', 'const session = await requireSession(req);\n  const { account_id');
    expect(unauthenticatedRoutes([route], new Map([['server/index.ts', guarded], model])).map((x) => x.severity)).not.toContain('critical');
  });
});
