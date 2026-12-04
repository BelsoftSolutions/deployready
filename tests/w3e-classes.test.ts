import { isCriticalAllowed, setCriticalTierEnabled, tierFinding } from '../src/analysis/criticalTier';
import { authHeaderPresenceOnly } from '../src/analysis/vuln/edgeAuth';
import { edgeFunctionNoAuth } from '../src/analysis/vuln/edgeFn';
import { passwordGate, secretHandout } from '../src/analysis/vuln/handoutGate';
import { HistoryParser, pemMarkerIsCode } from '../src/secrets/history';
import { byRule, scanFiles } from './w2-helpers';

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (role: string) => b64({ alg: 'HS256', typ: 'JWT' }) + '.' + b64({ iss: 'supabase', ref: 'kqzpxwvbnmlrtyhgfdsa', role, iat: 1700000000, exp: 2000000000 }) + '.' + 'Qm7Zk3Lp9Xc2Vb8Nt4Rw6Yd1Hf5Jg0Sa3Ue7Io2Pq4';
const sevs = (f: { severity: string }[]) => f.map((x) => x.severity);

describe('w3e 1: possible-hardcoded-secret precision', () => {
  it('the public anon JWT in pg_net cron headers is not a secret', async () => {
    const a = jwt('anon');
    const f = await scanFiles({
      'supabase/migrations/001_cron.sql': `select net.http_post(url := 'https://x.supabase.co/functions/v1/job', headers := jsonb_build_object('Content-Type', 'application/json', 'Authorization', 'Bearer ${a}'));\nselect net.http_post(url := 'u', headers := '{"Authorization": "Bearer ${a}"}'::jsonb);\n`,
    });
    expect(f.filter((x) => /secret/.test(x.rule))).toEqual([]);
  });
  it('a service_role JWT in the same place is still critical', async () => {
    const f = await scanFiles({ 'supabase/migrations/001_cron.sql': `select net.http_post(url := 'u', headers := jsonb_build_object('Authorization', 'Bearer ${jwt('service_role')}'));\n` });
    expect(sevs(byRule(f, 'hardcoded-secret'))).toEqual(['critical']);
  });
  it('the word Authorization in a SQL comment is not a credential', async () => {
    const f = await scanFiles({
      'supabase/migrations/002_fn.sql': `-- Authorization: caller must be authenticated and an Admin or Teacher\n-- Authorization: has_role(auth.uid(), 'admin')\n-- 2. Authorization: user must own the entry (checked via auth.uid())\nselect 1;\n`,
    });
    expect(f.filter((x) => /secret/.test(x.rule))).toEqual([]);
  });
  it('a Facebook client token is a public app identifier (not a warning)', async () => {
    const tok = ['a1b2', 'c3d4', 'e5f6', '0718', '293a', '4b5c', '6d7e', '8f90'].join('');
    const f = await scanFiles({ 'src/fb.ts': `window.FB.init({ appId: '1234567890', clientToken: '${tok}' });\n` });
    expect(byRule(f, 'possible-hardcoded-secret').filter((x) => x.severity !== 'info')).toEqual([]);
  });
  it('a secret-named literal in code is still a warning', async () => {
    const f = await scanFiles({ 'src/cfg.ts': `export const clientSecret = '${'Zq8' + 'Lm2Xc9' + 'Vb4Nt7Rk1Wd'}';\n` });
    expect(sevs(byRule(f, 'possible-hardcoded-secret'))).toEqual(['warning']);
  });
});

const INV = `create table public.invoices (id bigint primary key, user_id uuid, amount int, share_token text, email text);\nalter table public.invoices enable row level security;\n`;
const defs = async (extra: string) => sevs(byRule(await scanFiles({ 'supabase/migrations/20240101_a.sql': INV + extra }), 'security-definer-rls-bypass'));
describe('w3e 2: security definer rls bypass', () => {
  it('a zero-argument session helper counts as a caller check', async () => {
    const fn = (body: string) => `create function public.my_invoices() returns setof public.invoices language plpgsql security definer set search_path = public as $$ begin ${body} end $$;\n`;
    expect(await defs(fn('return query select * from public.invoices where user_id = public.get_my_student_id();'))).toEqual([]);
    expect(await defs(fn('if not public.is_teacher() then raise exception \'x\'; end if; return query select * from public.invoices;'))).toEqual([]);
    expect(await defs(fn("return query select * from public.invoices where user_id = current_setting('app.user_id')::uuid;"))).toEqual([]);
  });
  it('a function gated by a secret token argument is info, an open lookup by id is not', async () => {
    const gated = `create function public.get_invoice(_token text) returns setof public.invoices language sql security definer set search_path = public as $$ select * from public.invoices where share_token = _token $$;\n`;
    expect(await defs(gated)).toEqual(['info']);
    const open = `create function public.get_invoice(p_id bigint) returns setof public.invoices language sql security definer set search_path = public as $$ select * from public.invoices where id = p_id $$;\n`;
    expect(await defs(open)).toEqual(['critical']);
  });
  it('a server-only function (revoked from public and authenticated) is info', async () => {
    const f = `create function public.sweep(p_id bigint) returns setof public.invoices language sql security definer set search_path = public as $$ select * from public.invoices where id = p_id $$;\nrevoke execute on function public.sweep(bigint) from public, authenticated;\ngrant execute on function public.sweep(bigint) to service_role;\n`;
    expect(await defs(f)).toEqual(['info']);
  });
});

describe('w3e 3: xss-sink and command-injection', () => {
  const xss = async (src: string) => sevs(byRule(await scanFiles({ 'src/a.tsx': src }), 'xss-sink'));
  it('katex output with trust: false (or no trust option) is not a sink problem', async () => {
    expect(await xss(`import katex from 'katex';\nexport const A = ({ tex }: any) => <p dangerouslySetInnerHTML={{ __html: katex.renderToString(tex, { trust: false }) }} />;\n`)).toEqual([]);
  });
  it('katex with trust: true is still flagged', async () => {
    expect(await xss(`import katex from 'katex';\nexport const A = ({ tex }: any) => <p dangerouslySetInnerHTML={{ __html: katex.renderToString(tex, { trust: true }) }} />;\n`)).toEqual(['warning']);
  });
  it('DOMPurify inside useMemo is sanitized', async () => {
    expect(await xss(`import DOMPurify from 'dompurify';\nexport function A({ html }: any) {\n  const out = useMemo(() => DOMPurify.sanitize(html, { ALLOWED_TAGS: ['b'] }), [html]);\n  return <p dangerouslySetInnerHTML={{ __html: out }} />;\n}\n`)).toEqual([]);
  });
  it('a prop rendered raw is still a warning', async () => {
    expect(await xss(`export const A = ({ x }: any) => <p dangerouslySetInnerHTML={{ __html: x }} />;\n`)).toEqual(['warning']);
  });
  it('shell-quoted interpolations are info; an unquoted one stays critical', async () => {
    const run = async (line: string) => sevs(byRule(await scanFiles({ 'src/run.ts': `import { exec } from 'child_process';\nexport function go(path: string, req: any) {\n  ${line}\n}\n` }), 'command-injection'));
    expect(await run('exec(`ls ${shellQuote(path)}`);')).toEqual(['info']);
    expect(await run('exec(`git clone ${shellQuote(path)} ${shellQuote("/tmp/x")}`);')).toEqual(['info']);
    expect(await run('exec(`ls ${req.query.dir}`);')).toEqual(['critical']);
    expect(await run('exec(`ls ${shellQuote(path)} ${req.query.dir}`);')).toEqual(['critical']);
  });
});

describe('w3e 4a: secret-handout', () => {
  const F = 'supabase/functions/get-key/index.ts';
  const body = (guard: string, ret: string) => `Deno.serve(async (req) => {\n${guard}  const apiKey = Deno.env.get('OPENAI_API_KEY');\n  ${ret}\n});\n`;
  const USER = `  const { data: { user } } = await sb.auth.getUser();\n  if (!user) return new Response('no', { status: 401 });\n`;
  it('is a proof-based critical', () => {
    expect(isCriticalAllowed('secret-handout')).toBe(true);
    setCriticalTierEnabled(true);
    try {
      expect(tierFinding(secretHandout(F, body(USER, "return new Response(JSON.stringify({ key: apiKey }));"))[0]!).severity).toBe('critical');
    } finally {
      setCriticalTierEnabled(false);
    }
  });
  it('returning the key after only a signed-in check is critical', () => {
    expect(sevs(secretHandout(F, body(USER, "return new Response(JSON.stringify({ key: apiKey }));")))).toEqual(['critical']);
    expect(sevs(secretHandout(F, body('', "return Response.json({ k: Deno.env.get('OPENAI_API_KEY') });")))).toEqual(['critical']);
  });
  it('using the key upstream, or an admin / shared-secret gate, is fine', () => {
    expect(secretHandout(F, body(USER, "const r = await fetch('https://api.openai.com/v1/x', { headers: { Authorization: `Bearer ${apiKey}` } }); return new Response(await r.text());"))).toEqual([]);
    expect(secretHandout(F, body(USER, "return new Response(JSON.stringify({ configured: Boolean(apiKey) }));"))).toEqual([]);
    expect(secretHandout(F, body(USER + "  if (!(await isAdmin(user.id))) return new Response('no', { status: 403 });\n", "return new Response(JSON.stringify({ key: apiKey }));"))).toEqual([]);
  });
  it('public config values are not secrets', () => {
    expect(secretHandout(F, "Deno.serve(async () => { const k = Deno.env.get('MAPBOX_PUBLIC_TOKEN'); return new Response(JSON.stringify({ k })); });")).toEqual([]);
  });
});

describe('w3e 4b: Authorization header present but never validated', () => {
  const H = "import { createClient } from 'npm:@supabase/supabase-js@2';\nconst admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n";
  const run = (body: string) => edgeFunctionNoAuth('supabase/functions/sync-things/index.ts', `${H}Deno.serve(async (req) => { ${body} });`).map((f) => f.severity);
  const WRITE = "await admin.from('things').insert({ a: 1 }); return new Response('ok');";
  it('presence / Bearer-prefix checks are not authentication', () => {
    expect(run(`const authHeader = req.headers.get('Authorization'); if (!authHeader || !authHeader.startsWith('Bearer ')) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual(['critical']);
    expect(run(`if (!req.headers.get('Authorization')?.startsWith('Bearer ')) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual(['critical']);
    expect(run(`const h = req.headers.get('authorization'); const token = h!.replace('Bearer ', ''); if (!token) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual(['critical']);
  });
  it('validating or comparing the token is authentication', () => {
    expect(run(`const h = req.headers.get('Authorization')!; const { data: { user } } = await admin.auth.getUser(h.replace('Bearer ', '')); if (!user) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual([]);
    expect(run(`const h = req.headers.get('authorization'); if (h !== 'Bearer ' + Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual([]);
    expect(run(`const h = req.headers.get('Authorization'); const token = h!.replace('Bearer ', ''); if (!(await verifyToken(token))) return new Response('no'); ${WRITE}`)).toEqual([]);
  });
  it('helper: presence-only vs forwarded', () => {
    expect(authHeaderPresenceOnly("const a = req.headers.get('Authorization'); if (!a) return 401;")).toBe(true);
    expect(authHeaderPresenceOnly("const a = req.headers.get('Authorization'); const c = createClient(u, k, { global: { headers: { Authorization: a } } });")).toBe(false);
  });
});

describe('w3e 4c: payment amount from the client without authentication', () => {
  const pay = (guard: string) => `import Stripe from 'npm:stripe@14';\nDeno.serve(async (req) => {\n${guard}  const { amount } = await req.json();\n  const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY')!);\n  const s = await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price_data: { currency: 'usd', product_data: { name: 'x' }, unit_amount: amount }, quantity: 1 }], success_url: 'https://a.test/ok' });\n  return new Response(JSON.stringify({ url: s.url }));\n});\n`;
  const ex = (src: string) => scanFiles({ 'supabase/functions/pay/index.ts': src }).then((f) => byRule(f, 'payment-amount-from-client'));
  it('an unauthenticated edge function is proven; the tier keeps critical', async () => {
    const f = await ex(pay(''));
    expect(sevs(f)).toEqual(['critical']);
    expect(f[0]!.proven).toBe(true);
    setCriticalTierEnabled(true);
    try {
      expect(tierFinding(f[0]!).severity).toBe('critical');
      expect(tierFinding({ ...f[0]!, proven: false }).severity).toBe('warning');
    } finally {
      setCriticalTierEnabled(false);
    }
  });
  it('a function that checks the caller is not proven (capped by the tier)', async () => {
    const f = await ex(pay("  const { data: { user } } = await sb.auth.getUser(); if (!user) return new Response('no', { status: 401 });\n"));
    expect(f.map((x) => x.proven)).toEqual([undefined]);
  });
});

describe('w3e 4d: hardcoded password gates', () => {
  const GATE = (v: string) => `import { useState } from 'react';\nconst ADMIN_PASSWORD = '${v}';\nexport function Gate() {\n  const [pw, setPw] = useState('');\n  return pw === ADMIN_PASSWORD ? <b>in</b> : <input value={pw} onChange={(e) => setPw(e.target.value)} />;\n}\n`;
  const VAL = 'gate-' + 'Qx7Lm2';
  it('a password constant compared with the input is a critical hardcoded-secret (value never printed)', () => {
    const f = passwordGate('src/Gate.tsx', GATE(VAL));
    expect(f.map((x) => `${x.rule}:${x.severity}:${x.line}`)).toEqual(['hardcoded-secret:critical:2']);
    expect(JSON.stringify(f)).not.toContain(VAL);
  });
  it('works in an edge function and with an inline literal', () => {
    const edge = `const VALID_PASSWORD = '${VAL}';\nDeno.serve(async (req) => { const { password } = await req.json(); if (password !== VALID_PASSWORD) return new Response('no', { status: 401 }); return new Response('ok'); });\n`;
    expect(sevs(passwordGate('supabase/functions/data-api/index.ts', edge))).toEqual(['critical']);
    const inline = `const f = async (req: Request) => { const { password } = await req.json(); if (password === '${VAL}') return new Response('ok'); };\n`;
    expect(sevs(passwordGate('supabase/functions/data-api/index.ts', inline))).toEqual(['critical']);
  });
  it('env-based compares, plain labels, and server-only code are not flagged', () => {
    expect(passwordGate('src/Gate.tsx', GATE(VAL).replace(`'${VAL}'`, 'import.meta.env.VITE_X'))).toEqual([]);
    expect(passwordGate('src/Field.tsx', "import { useState } from 'react';\nconst PASSWORD_LABEL = 'Password';\nexport const F = ({ type }: any) => (type === 'password' ? <i /> : null);\n")).toEqual([]);
    expect(passwordGate('server/auth.js', `const ADMIN_PASSWORD = '${VAL}';\nmodule.exports = (pw) => pw === ADMIN_PASSWORD;\n`)).toEqual([]);
    expect(passwordGate('src/Gate.test.tsx', GATE(VAL))).toEqual([]);
  });
  it('end to end the gate is reported as a critical hardcoded-secret', async () => {
    const f = await scanFiles({ 'src/Gate.tsx': GATE(VAL) });
    expect(f.filter((x) => x.rule === 'hardcoded-secret').map((x) => x.severity)).toEqual(['critical']);
    expect(JSON.stringify(f)).not.toContain(VAL);
  });
});

describe('w3e 5: secret-in-git-history ignores PEM marker strings in code', () => {
  const hits = (text: string) => {
    const p = new HistoryParser();
    p.feed('\x01abc1234');
    p.feed('+++ b/src/pem.ts');
    p.feed('+' + text);
    return p.hits.length;
  };
  it('marker strings used by stripping / regex code are not keys', () => {
    expect(pemMarkerIsCode("const body = pem.replace('-----BEGIN PRIVATE KEY-----', '').replace('-----END PRIVATE KEY-----', '');")).toBe(true);
    expect(hits("const body = pem.replace('-----BEGIN PRIVATE KEY-----', '').trim();")).toBe(0);
    expect(hits("const re = /-----BEGIN PRIVATE KEY-----([\\s\\S]+)-----END PRIVATE KEY-----/;")).toBe(0);
  });
  it('a real key header is still found', () => {
    const body = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC'; // a base64 body line (not a real key)
    const withBody = (header: string): number => {
      const p = new HistoryParser();
      for (const l of ['\x01abc1234', '+++ b/src/pem.ts', '+' + header, '+' + body, '+' + body]) p.feed(l);
      return p.hits.length;
    };
    expect(withBody('-----BEGIN PRIVATE KEY-----')).toBe(1);
    expect(hits('-----BEGIN PRIVATE KEY-----')).toBe(0); // a header with no key body behind it is not a leaked key
    expect(hits('"private_key": "-----BEGIN PRIVATE KEY-----\\n' + body + body.slice(0, 20) + '\\n"')).toBe(1);
  });
});
