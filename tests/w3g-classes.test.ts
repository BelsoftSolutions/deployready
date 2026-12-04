import { edgeFunctionNoAuth } from '../src/analysis/vuln/edgeFn';
import { scanFiles } from './w2-helpers';
import { capRepeatedCriticals } from '../src/analysis/groupNotes';
import type { Finding } from '../src/types';

const head = `import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';\nconst admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n`;
const run = (name: string, body: string, pre = ''): Array<{ rule: string; severity: string; description: string }> =>
  edgeFunctionNoAuth(`supabase/functions/${name}/index.ts`, `${pre}${head}Deno.serve(async (req) => { ${body} });`);
const sev = (name: string, body: string, pre = ''): string[] => run(name, body, pre).map((f) => f.severity);
const WRITE = `const { id } = await req.json(); await admin.from('posts').update({ a: 1 }).eq('id', id); return new Response('ok');`;

describe('w3g: unknown auth shape cannot be critical (edge-function-no-auth)', () => {
  it('no auth-like construct at all with a client-keyed service-role write stays critical', () => {
    expect(sev('rename', WRITE)).toEqual(['critical']);
  });
  it('a header compared with the service key via includes is not critical', () => {
    expect(sev('job-a', `const h = req.headers.get('Authorization') ?? ''; if (!h.includes(Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!)) return new Response('no', { status: 401 }); ${WRITE}`)).not.toContain('critical');
  });
  it('an imported local helper named like a guard is not critical, with the manual-verify message', () => {
    const f = run('job-b', `const who = await getCallerSession(req); ${WRITE}`, `import { getCallerSession } from '../_shared/ctx.ts';\n`);
    expect(f.map((x) => x.severity)).toEqual(['warning']);
    expect(f[0]!.description).toMatch(/auth present but unrecognized shape; verify manually/i);
  });
  it('a wrapper call with an auth option is not critical', () => {
    expect(sev('job-c', `return withSupabase({ auth: 'user' }, async () => { ${WRITE} });`)).not.toContain('critical');
  });
  it('serve(withAuth(handler)) style wrapper is not critical', () => {
    const src = `${head}async function handler(req: Request) { ${WRITE} }\nDeno.serve(withAuthenticatedUser(handler));`;
    expect(edgeFunctionNoAuth('supabase/functions/job-d/index.ts', src).map((f) => f.severity)).not.toContain('critical');
  });
  it('a forwarded caller Authorization header is not critical', () => {
    expect(sev('job-e', `const c = createClient('u', 'k', { global: { headers: { Authorization: req.headers.get('Authorization')! } } }); ${WRITE}`)).not.toContain('critical');
  });
  it('an x-*-token header that is only read (never compared) is not a caller check: critical (w3i)', () => {
    expect(sev('job-f', `const t = req.headers.get('x-job-token'); log(t); ${WRITE}`)).toEqual(['critical']);
    expect(sev('job-f2', `const t = req.headers.get('x-job-token'); if (t !== expectedToken) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual([]);
  });
  it('a bare Authorization presence test is still not a construct: stays critical', () => {
    expect(sev('job-g', `if (!req.headers.get('Authorization')) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual(['critical']);
  });
  it('a paid API with the env key and no construct stays critical; with an auth wrapper it is a warning', () => {
    const paid = (guard: string) => `${guard} const { text } = await req.json(); await fetch('https://api.openai.com/v1/audio/speech', { method: 'POST', headers: { Authorization: 'Bearer ' + Deno.env.get('OPENAI_API_KEY') }, body: text }); return new Response('ok');`;
    expect(sev('speak', paid(''))).toEqual(['critical']);
    expect(sev('speak2', paid(`const user = await requireSignedIn(req);`), `import { requireSignedIn } from '../_shared/auth.ts';\n`)).toEqual([]);
    expect(sev('speak3', paid(`await ctx.verify(req);`))).not.toContain('critical');
  });
});

describe('w3g: edge-function-token-vending needs an issued token in the response', () => {
  const vend = (resp: string) => `const r = await fetch('https://id.example.com/oauth/token', { method: 'POST', body: 'grant_type=client_credentials&client_secret=' + Deno.env.get('IDP_CLIENT_SECRET') }); const j = await r.json(); ${resp}`;
  it('returns access_token from the response body: vending', () => {
    const f = edgeFunctionNoAuth('supabase/functions/get-token/index.ts', `Deno.serve(async (req) => { ${vend(`return new Response(JSON.stringify({ access_token: j.access_token }));`)} });`);
    expect(f.map((x) => x.rule)).toEqual(['edge-function-token-vending']);
  });
  it('the word token only in a message is not vending', () => {
    const f = edgeFunctionNoAuth('supabase/functions/sync-things/index.ts', `Deno.serve(async (req) => { ${vend(`return new Response(JSON.stringify({ message: 'token refreshed upstream', ok: j.ok }));`)} });`);
    expect(f.map((x) => x.rule)).not.toContain('edge-function-token-vending');
  });
  it('auth.admin.generateLink returned to anyone is vending', () => {
    const f = edgeFunctionNoAuth('supabase/functions/magic/index.ts', `${head}Deno.serve(async (req) => { const { email } = await req.json(); const { data } = await admin.auth.admin.generateLink({ type: 'magiclink', email }); return new Response(JSON.stringify({ hashed_token: data.properties.hashed_token })); });`);
    expect(f.map((x) => x.rule)).toContain('edge-function-token-vending');
  });
});

describe('w3g: missing-auth-route', () => {
  const express = (body: string) => `const express = require('express');\nconst router = express.Router();\n${body}\nmodule.exports = router;\n`;
  const base = { 'package.json': '{"dependencies":{"express":"4.18.2"}}', 'src/auth.js': `const jwt = require('jsonwebtoken');\nmodule.exports = (req, res, next) => { jwt.verify(req.headers.authorization, 'x'); next(); };\n` };
  const rule = async (files: Record<string, string>) => (await scanFiles({ ...base, ...files })).filter((f) => f.rule === 'missing-auth-route').map((f) => f.severity);
  it('a 410 gone stub is not flagged', async () => {
    expect(await rule({ 'src/routes/old.js': express(`router.post('/api/orders/legacy', (req, res) => { res.status(410).json({ error: 'gone' }); });`) })).toEqual([]);
  });
  it('a 501 not implemented stub is not flagged', async () => {
    expect(await rule({ 'src/routes/todo.js': express(`router.delete('/api/orders/:id', (req, res) => res.status(501).send('not implemented'));`) })).toEqual([]);
  });
  it('a route wrapped in authenticated(handler) is recognised', async () => {
    expect(await rule({ 'src/routes/o.js': express(`router.post('/api/orders', authenticated(async (req, res) => { await db.orders.create(req.body); res.json({ ok: true }); }));`) })).toEqual([]);
  });
  it('an unguarded mutating route is still reported', async () => {
    expect((await rule({ 'src/routes/o.js': express(`router.delete('/api/orders/:id', async (req, res) => { await db.orders.destroy(req.params.id); res.json({ ok: true }); });`) })).length).toBeGreaterThan(0);
  });
});

describe('w3g: static findings in dev / test / script code are info', () => {
  const sevFor = async (file: string, src: string, rule: string) => (await scanFiles({ [file]: src })).filter((f) => f.rule === rule).map((f) => f.severity);
  it('eval in a scripts/ file is info, in app code it is not', async () => {
    const src = `const x = process.argv[2];\nconsole.log(eval(x));\n`;
    expect(await sevFor('scripts/calc.js', src, 'eval-usage')).toEqual(['info']);
    expect(await sevFor('qa/calc.js', src, 'eval-usage')).toEqual(['info']);
    expect((await sevFor('src/calc.js', src, 'eval-usage'))[0]).not.toBe('info');
  });
  it('eval in a *.spec.* file is info', async () => {
    expect(await sevFor('src/util.spec.js', `const x = process.argv[2];\nconsole.log(eval(x));\n`, 'eval-usage')).toEqual(['info']);
  });
  it('SQL string building in scripts/ and mocks/ is info', async () => {
    const src = `const db = require('pg');\nasync function f(req) { return db.query("SELECT * FROM t WHERE id = " + req.query.id); }\n`;
    expect(await sevFor('src/api.js', src, 'sql-injection')).not.toContain('info');
    expect(await sevFor('src/mocks/api.js', src, 'sql-injection')).toEqual(['info']);
  });
  it('a forged test secret in a mock dir is info; a live-shaped key in a mock dir is a warning, never critical', async () => {
    const fake = `const SECRET = '${'dummy' + '_'.repeat(2) + 'secret'}';\nconst jwt = require('jsonwebtoken');\nmodule.exports = jwt.sign({ role: 'admin' }, SECRET);\n`;
    const rules = (await scanFiles({ 'mocks/token.js': fake })).filter((f) => /secret|jwt/.test(f.rule)).map((f) => f.severity);
    expect(rules.every((s) => s === 'info')).toBe(true);
    const live = `const k = '${'sk_' + 'live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2'}';\n`;
    const out = (await scanFiles({ 'mocks/pay.js': live })).filter((f) => f.rule === 'hardcoded-secret').map((f) => f.severity);
    expect(out).toEqual(['warning']);
  });
});

describe('w3g: security-definer-rls-bypass guards', () => {
  const T = 'create table public.orders (id uuid primary key, user_id uuid, email text, phone text, status text, total int);\nalter table public.orders enable row level security;\ncreate policy "own" on public.orders for select to authenticated using (user_id = auth.uid());\n';
  const fn = (name: string, body: string) => `create or replace function public.${name}(p_id uuid) returns void language plpgsql security definer set search_path = public as $$ begin ${body} end $$;\n`;
  const sevs = async (sql: string) => (await scanFiles({ 'supabase/migrations/001.sql': sql })).filter((f) => f.rule === 'security-definer-rls-bypass').map((f) => f.severity);
  it('unguarded stays critical', async () => {
    expect(await sevs(T + fn('mark_done', `update public.orders set status = 'done' where id = p_id;`))).toEqual(['critical']);
  });
  it('a body that calls an internal admin guard is info or absent, never critical', async () => {
    const s = await sevs(T + fn('mark_done', `perform _req_admin(); update public.orders set status = 'done' where id = p_id;`));
    expect(s).not.toContain('critical');
    const s2 = await sevs(T + fn('mark_done2', `if not is_admin() then raise exception 'x'; end if; update public.orders set status = 'done' where id = p_id;`));
    expect(s2).not.toContain('critical');
  });
  it('EXECUTE revoked from anon and authenticated is info or absent', async () => {
    const s = await sevs(T + fn('mark_done', `update public.orders set status = 'done' where id = p_id;`) + 'revoke execute on function public.mark_done(uuid) from anon, authenticated;\n');
    expect(s).not.toContain('critical');
    expect(s).not.toContain('warning');
  });
});

describe('w3g: concentration cap applies to edge-function-no-auth only in a dominated app', () => {
  const mk = (i: number): Finding => ({ rule: 'edge-function-no-auth', title: `f${i}`, severity: 'critical', category: 'security', source: 'static', file: `supabase/functions/f${i}/index.ts`, line: 3, description: 'd', recommendation: 'r' } as Finding);
  it('below 26 criticals in the app every open function stays listed', () => {
    const fs = Array.from({ length: 8 }, (_, i) => mk(i));
    capRepeatedCriticals(fs);
    expect(fs.filter((f) => f.severity === 'critical' && f.rule === 'edge-function-no-auth')).toHaveLength(8);
  });
  it('more than 25 criticals keep three and group the rest', () => {
    const fs = Array.from({ length: 26 }, (_, i) => mk(i));
    capRepeatedCriticals(fs);
    expect(fs.filter((f) => f.severity === 'critical' && f.rule === 'edge-function-no-auth')).toHaveLength(3);
    expect(fs.some((f) => f.severity === 'info' && /23 more "edge-function-no-auth"/.test(f.title))).toBe(true);
  });
});
