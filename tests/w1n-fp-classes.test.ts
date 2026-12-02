import { scanFiles, byRule } from './w2-helpers';

const sev = (f: Awaited<ReturnType<typeof scanFiles>>, rule: string): string[] => byRule(f, rule).map((x) => x.severity);
const FAKE_JWT_HEAD = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9';

describe('w1n: fake / demo credentials are not critical', () => {
  it('a header-only JWT-looking Bearer value in a test file is not critical', async () => {
    const f = await scanFiles({ 'src/tests/rbac.test.ts': `const meta = {\n  authorizationHeader: "Bearer ${FAKE_JWT_HEAD}",\n};\n` });
    expect(sev(f, 'hardcoded-secret')).not.toContain('critical');
  });
  it('a truncated mock JWT in a demo UI component is not critical', async () => {
    const f = await scanFiles({ 'src/components/Demo.tsx': `export const sample = {\n  authorization: "Bearer ${FAKE_JWT_HEAD}.secret",\n};\n` });
    expect(sev(f, 'hardcoded-secret')).not.toContain('critical');
  });
  it('still critical: a provider key shape in app code', async () => {
    const key = 'sk_' + 'live_' + 'Q7rT4vK9mZx2LpW8nB3cD6fH';
    const f = await scanFiles({ 'src/pay.ts': `const stripe = new Stripe("${key}");\n` });
    expect(sev(f, 'hardcoded-secret')).toContain('critical');
  });
});

describe('w1n: client-side API wrappers are not routes', () => {
  const CLIENT = `import axios from 'axios';\nconst api = axios.create({ baseURL: '/' });\nexport const bookingsApi = {\n  create: (d: any) => api.post('/api/bookings', d),\n  remove: (id: string) => api.delete('/api/bookings/' + id),\n};\n`;
  const SERVER = `const express = require('express');\nconst router = express.Router();\nconst jwt = require('jsonwebtoken');\nrouter.delete('/api/bookings/:id', (req, res) => { res.json({}); });\nmodule.exports = router;\n`;
  it('axios wrapper in src/lib is not flagged', async () => {
    const f = await scanFiles({ 'package.json': '{"dependencies":{"axios":"1.0.0"}}', 'src/lib/api.ts': CLIENT, 'src/lib/auth.ts': 'export const requireAuth = () => jwt.verify();' });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });
  it('still flagged: an express route file that also calls fetch', async () => {
    const f = await scanFiles({ 'package.json': '{"dependencies":{"express":"4.0.0"}}', 'server/routes.js': SERVER + "fetch('https://x.example');\n" });
    expect(byRule(f, 'missing-auth-route').length).toBeGreaterThan(0);
  });
});

describe('w1n: safe SECURITY DEFINER helpers', () => {
  const sql = (fn: string) => ({ 'supabase/migrations/001.sql': `create table public.user_roles (user_id uuid, role text);\nalter table public.user_roles enable row level security;\n${fn}\n` });
  it('has_role with fixed search_path returning exists() is info', async () => {
    const f = await scanFiles(sql(`CREATE FUNCTION public.has_role(_user_id uuid, _role text) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$ SELECT EXISTS (SELECT 1 FROM public.user_roles WHERE user_id = _user_id AND role = _role) $$;`));
    expect(sev(f, 'security-definer-rls-bypass').filter((s) => s !== 'info')).toEqual([]);
  });
  it('a pin-gated writer is info/not critical', async () => {
    const f = await scanFiles(sql(`CREATE FUNCTION public.admin_wipe(_pin text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN IF NOT public.verify_admin_pin(_pin) THEN RAISE EXCEPTION 'no'; END IF; DELETE FROM public.user_roles; END; $$;`));
    expect(sev(f, 'security-definer-rls-bypass').filter((s) => s !== 'info')).toEqual([]);
  });
  it('still flagged: an unguarded definer function that returns roles of anyone', async () => {
    const f = await scanFiles(sql(`CREATE FUNCTION public.list_roles() RETURNS SETOF public.user_roles LANGUAGE sql SECURITY DEFINER SET search_path = public AS $$ SELECT * FROM public.user_roles $$;`));
    expect(sev(f, 'security-definer-rls-bypass').filter((s) => s !== 'info').length).toBeGreaterThan(0);
  });
});

describe('w1n: xss-sink with escaped markup', () => {
  const ESC = 'const esc = (s: string) => s.replace(/[&<>"\']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c] ?? c));\n';
  it('document.write of html built with a local escape helper is info', async () => {
    const f = await scanFiles({ 'src/print.ts': `${ESC}const build = (p: any) => \`<b>\${esc(p.a)}</b><i>\${esc(p.b)}</i><u>\${esc(p.c)}</u>\`;\nexport function open(p: any) { const html = build(p); const w = window.open(''); w!.document.write(html); }\n` });
    expect(sev(f, 'xss-sink').filter((s) => s !== 'info')).toEqual([]);
  });
  it('still flagged: document.write of unescaped location.hash', async () => {
    const f = await scanFiles({ 'src/print.ts': `export function open() { document.write('<b>' + location.hash + '</b>'); }\n` });
    expect(sev(f, 'xss-sink').length).toBeGreaterThan(0);
    expect(sev(f, 'xss-sink').every((s) => s === 'info')).toBe(false);
  });
});

describe('w1n: secret-named keys with descriptions and addresses', () => {
  it('a sentence value and an on-chain address are not secrets', async () => {
    const f = await scanFiles({
      'scripts/v.js': "const vars = {\n  'APP_API_SECRET': 'Required if ENABLE_SYNC=true',\n};\n",
      'components/pay.tsx': 'const WLD_COIN_TOKEN_CONTRACT = "0x' + 'ab12'.repeat(10) + '";\n',
    });
    expect(byRule(f, 'possible-hardcoded-secret').filter((x) => x.severity !== 'info')).toEqual([]);
  });
  it('still flagged: a random secret-named literal', async () => {
    const f = await scanFiles({ 'src/cfg.js': "const apiSecret = 'k8Jd92LmQp3Xv7Zt5Rw1Nb4Yc6Hs0Ae';\n" });
    expect(byRule(f, 'possible-hardcoded-secret').length).toBeGreaterThan(0);
  });
  it('quote/calculate endpoints are public by design', async () => {
    const f = await scanFiles({ 'package.json': '{"dependencies":{"express":"4"}}', 'auth.js': "const jwt=require('jsonwebtoken');const requireAuth=(r,s,n)=>jwt.verify(r.headers.authorization,'x');module.exports={requireAuth};\n", 'routes.js': "const express=require('express');const r=express.Router();r.post('/api/discounts/calculate',(q,s)=>s.json({}));module.exports=r;\n" });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });
});
