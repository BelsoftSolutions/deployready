import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';
import { analyzeSql } from '../src/analysis/rls';
import { scanFirebaseRules } from '../src/firebase/rules';

// 0.8.0 real-app review: generic false-positive classes (grants applied by DO loops, snapshot dumps, guard names, markers).
// Every case has a "must still detect" twin so a fix does not silence the true positive.

function scanFiles(files: Record<string, string>): Promise<Awaited<ReturnType<typeof VulnerabilityDetector.scan>>> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w1i-'));
  for (const [rel, content] of Object.entries(files)) {
    const abs = path.join(dir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return VulnerabilityDetector.scan(dir).finally(() => fs.rmSync(dir, { recursive: true, force: true }));
}

const sev = (f: Array<{ rule: string; severity: string }>, rule: string): string[] => f.filter((x) => x.rule === rule).map((x) => x.severity);

const TABLE =
  'create table public.invoices (id uuid primary key, user_id uuid not null, email text, amount_cents int);\n' +
  'alter table public.invoices enable row level security;\n' +
  'create policy "own" on public.invoices for select to authenticated using (user_id = auth.uid());\n';
const DEFINER = (name: string, body = 'select * from public.invoices'): string =>
  `create or replace function public.${name}(p_user uuid) returns setof public.invoices language sql security definer set search_path = public as $$ ${body} $$;\n`;

describe('security-definer-rls-bypass: execute revoked in later migrations', () => {
  const mig = (n: string): string => `supabase/migrations/${n}.sql`;

  it('still reports an exposed definer function that reads a private table', async () => {
    const f = await scanFiles({ [mig('001_a')]: TABLE + DEFINER('list_invoices') });
    expect(sev(f, 'security-definer-rls-bypass')).toEqual(['critical']);
  });

  it('REVOKE ALL ... FROM PUBLIC, anon, authenticated in a later migration', async () => {
    const f = await scanFiles({
      [mig('001_a')]: TABLE + DEFINER('list_invoices'),
      [mig('002_b')]: 'revoke all on function public.list_invoices(uuid) from public, anon, authenticated;\ngrant execute on function public.list_invoices(uuid) to service_role;\n',
    });
    expect(sev(f, 'security-definer-rls-bypass')).toEqual([]);
  });

  it('a DO loop that revokes by LIKE pattern and IN list (later migration)', async () => {
    const loop =
      "DO $$\nDECLARE f text;\nBEGIN\n  FOR f IN SELECT format('%I(%s)', p.proname, pg_get_function_identity_arguments(p.oid))\n" +
      "    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace\n    WHERE n.nspname = 'public' AND (p.proname LIKE 'loyalty\\_%' OR p.proname IN ('get_totals'))\n  LOOP\n" +
      "    EXECUTE format('REVOKE ALL ON FUNCTION public.%s FROM public, anon, authenticated', f);\n    EXECUTE format('GRANT EXECUTE ON FUNCTION public.%s TO service_role', f);\n  END LOOP;\nEND $$;\n";
    const f = await scanFiles({
      [mig('001_a')]: TABLE + DEFINER('loyalty_list') + DEFINER('get_totals') + DEFINER('other_list'),
      [mig('002_b')]: loop,
    });
    const hits = f.filter((x) => x.rule === 'security-definer-rls-bypass');
    // only the function the loop's filter does not name stays reported
    expect(hits).toHaveLength(1);
    expect(hits[0]!.title).toContain('other_list');
  });

  it('a FOREACH loop over an array of function signatures', async () => {
    const loop =
      "DO $$\nDECLARE fn text;\nBEGIN\n  FOREACH fn IN ARRAY ARRAY['public.list_invoices(uuid)'] LOOP\n" +
      "    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, anon, authenticated', fn);\n  END LOOP;\nEND $$;\n";
    const f = await scanFiles({ [mig('001_a')]: TABLE + DEFINER('list_invoices') + DEFINER('other_list'), [mig('002_b')]: loop });
    const hits = f.filter((x) => x.rule === 'security-definer-rls-bypass');
    expect(hits).toHaveLength(1);
    expect(hits[0]!.title).toContain('other_list');
  });

  it('a loop whose filter it cannot read removes nothing', async () => {
    const loop =
      "DO $$\nDECLARE f text;\nBEGIN\n  FOR f IN SELECT p.oid::regprocedure FROM pg_proc p WHERE p.proname NOT LIKE 'keep%' LOOP\n" +
      "    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, anon, authenticated', f);\n  END LOOP;\nEND $$;\n";
    const f = await scanFiles({ [mig('001_a')]: TABLE + DEFINER('list_invoices'), [mig('002_b')]: loop });
    expect(sev(f, 'security-definer-rls-bypass')).toEqual(['critical']);
  });

  it('a body that resolves the caller through an org membership helper is a guard', async () => {
    const f = await scanFiles({
      [mig('001_a')]: TABLE + DEFINER('list_invoices', 'select * from public.invoices where user_id = p_user and public.is_org_member(p_user)'),
    });
    expect(sev(f, 'security-definer-rls-bypass')).toEqual([]);
  });

  it('a body that calls a require_* helper is a guard', async () => {
    const f = await scanFiles({
      [mig('001_a')]: TABLE + DEFINER('list_invoices', "select * from public.invoices where user_id = p_user and public.staff_require_superadmin(p_user) is not null"),
    });
    expect(sev(f, 'security-definer-rls-bypass')).toEqual([]);
  });

  it('a password-verifying login RPC is info', async () => {
    const sql =
      'create table public.staff (id uuid primary key, email text, password_hash text);\nalter table public.staff enable row level security;\n' +
      "create or replace function public.staff_login(p_email text, p_password text) returns table(id uuid, email text) language sql security definer set search_path = public as $$ select s.id, s.email from public.staff s where s.email = p_email and s.password_hash = crypt(p_password, s.password_hash) $$;\n";
    const f = await scanFiles({ [mig('001_a')]: sql });
    expect(sev(f, 'security-definer-rls-bypass')).toEqual(['info']);
  });

  it('only service_role may execute: not reported', async () => {
    const f = await scanFiles({
      [mig('001_a')]: TABLE + DEFINER('list_invoices') + 'revoke all on function public.list_invoices(uuid) from public;\nrevoke execute on function public.list_invoices(uuid) from anon, authenticated;\ngrant execute on function public.list_invoices(uuid) to service_role;\n',
    });
    expect(sev(f, 'security-definer-rls-bypass')).toEqual([]);
  });
});

describe('snapshot / dump files are not migrations', () => {
  const snapshot = 'create table public.invoices (id uuid primary key, user_id uuid not null, email text);\n';
  it('a schema snapshot next to migrations that enable RLS: no rls-not-enabled', async () => {
    const f = await scanFiles({
      'supabase/migrations/001_a.sql': TABLE,
      'supabase/schema_snapshot_2026-01-01.sql': snapshot,
    });
    expect(sev(f, 'rls-not-enabled')).toEqual([]);
  });
  it('the same table in a real migration without RLS is still reported', async () => {
    const f = await scanFiles({ 'supabase/migrations/001_a.sql': snapshot });
    expect(sev(f, 'rls-not-enabled')).toEqual(['critical']);
  });
  it('a snapshot alone (no migrations) is still analysed', async () => {
    const f = await scanFiles({ 'supabase/schema_snapshot_2026-01-01.sql': snapshot });
    expect(sev(f, 'rls-not-enabled')).toHaveLength(1);
  });
  it('a later migration that enables RLS wins over the earlier create', async () => {
    const f = await scanFiles({
      'supabase/migrations/001_a.sql': snapshot,
      'supabase/migrations/002_b.sql': 'alter table public.invoices enable row level security;\ncreate policy "own" on public.invoices for select to authenticated using (user_id = auth.uid());\n',
    });
    expect(sev(f, 'rls-not-enabled')).toEqual([]);
  });
});

describe('view-rls-bypass and realtime', () => {
  const VIEW = 'create view public.v_invoices as select id, user_id, email from public.invoices;\n';
  it('a view whose API roles are revoked in a FOREACH loop is not exposed', async () => {
    const loop = "DO $$\nDECLARE v text;\nBEGIN\n  FOREACH v IN ARRAY ARRAY['v_invoices'] LOOP\n    EXECUTE format('revoke all on public.%I from anon, authenticated, public', v);\n  END LOOP;\nEND $$;\n";
    const f = await scanFiles({ 'supabase/migrations/001_a.sql': TABLE + VIEW + loop });
    expect(sev(f, 'view-rls-bypass')).toEqual([]);
  });
  it('a view filtered through an org helper is caller-scoped', async () => {
    const f = await scanFiles({ 'supabase/migrations/001_a.sql': TABLE + 'create view public.v_org as select id, user_id, email from public.invoices where user_id = public.current_org_id();\n' });
    expect(sev(f, 'view-rls-bypass')).toEqual([]);
  });
  it('an unrevoked view over a private table is still reported', async () => {
    const f = await scanFiles({ 'supabase/migrations/001_a.sql': TABLE + VIEW });
    expect(sev(f, 'view-rls-bypass')).toEqual(['critical']);
  });
});

describe('sql-injection is not raised for SQL files', () => {
  it('dollar-quoted template text in a migration', async () => {
    const sql = "update public.email_templates set body = $t$Hello {{name}}, select * from x where id = '{{id}}' " + '$t$ where key = ' + "'welcome';\n";
    const f = await scanFiles({ 'supabase/migrations/001_a.sql': sql });
    expect(sev(f, 'sql-injection')).toEqual([]);
  });
  it('real string building in code is still reported', async () => {
    const f = await scanFiles({ 'server/db.js': "const q = 'select * from users where id = ' + req.query.id;\ndb.query(q);\n" });
    expect(sev(f, 'sql-injection').length).toBeGreaterThan(0);
  });
});

describe('auth guard names', () => {
  it('router.use(<guard>) in the same file covers the routes below it', async () => {
    const src = "const express = require('express');\nconst router = express.Router();\nconst { verificarToken } = require('./auth');\nrouter.use(verificarToken);\nrouter.post('/items', (req, res) => res.json({}));\nrouter.delete('/items/:id', (req, res) => res.json({}));\nmodule.exports = router;\n";
    const f = await scanFiles({ 'package.json': JSON.stringify({ dependencies: { express: '4', jsonwebtoken: '9' } }), 'src/routes/items.js': src });
    expect(f.filter((x) => x.rule === 'missing-auth-route' && (x.file ?? '').endsWith('items.js'))).toEqual([]);
  });
  it('the same routes with no guard are still reported', async () => {
    const src = "const express = require('express');\nconst router = express.Router();\nrouter.post('/items', (req, res) => res.json({}));\nrouter.delete('/items/:id', (req, res) => res.json({}));\nmodule.exports = router;\n";
    const f = await scanFiles({ 'package.json': JSON.stringify({ dependencies: { express: '4', jsonwebtoken: '9' } }), 'src/routes/items.js': src });
    expect(f.filter((x) => x.rule === 'missing-auth-route' && (x.file ?? '').endsWith('items.js')).length).toBeGreaterThan(0);
  });
  it('a Next.js admin layout wrapping children in <AdminAuthGuard>', async () => {
    const f = await scanFiles({
      'package.json': JSON.stringify({ dependencies: { next: '14', react: '18' } }),
      'src/app/admin/layout.tsx': "import { AdminAuthGuard } from '@/components/auth/guard';\nexport default function L({ children }) { return <AdminAuthGuard>{children}</AdminAuthGuard>; }\n",
      'src/app/admin/stats/page.tsx': 'export default function P() { return <div>stats</div>; }\n',
    });
    expect(f.filter((x) => x.rule === 'missing-auth-route' && (x.file ?? '').endsWith('stats/page.tsx'))).toEqual([]);
  });
  it('an admin page with no layout guard is still reported', async () => {
    const f = await scanFiles({
      'package.json': JSON.stringify({ dependencies: { next: '14', react: '18' } }),
      'src/app/admin/stats/page.tsx': 'export default function P() { return <div>stats</div>; }\n',
    });
    expect(f.filter((x) => x.rule === 'missing-auth-route' && (x.file ?? '').endsWith('stats/page.tsx')).length).toBeGreaterThan(0);
  });
  const EDGE = (guard: string): string =>
    "import { createClient } from 'npm:@supabase/supabase-js';\nDeno.serve(async (req) => {\n" + guard +
    "  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n  const body = await req.json();\n  await admin.from('profiles').update({ role: body.role }).eq('id', body.id);\n  return new Response('ok');\n});\n";
  it('an edge function calling requireAdminOrServiceRole', async () => {
    const f = await scanFiles({ 'supabase/functions/set-role/index.ts': EDGE('  await requireAdminOrServiceRole(req);\n') });
    expect(f.filter((x) => x.rule === 'edge-function-no-auth')).toEqual([]);
  });
  it('an edge function with no check is still critical', async () => {
    const f = await scanFiles({ 'supabase/functions/set-role/index.ts': EDGE('') });
    expect(sev(f, 'edge-function-no-auth')).toEqual(['critical']);
  });
});

describe('hardcoded-secret markers', () => {
  const pem = '-----BEGIN ' + 'PRIVATE KEY-----';
  const run = (rel: string, code: string) => scanFiles({ [rel]: code }).then((f) => f.filter((x) => x.rule === 'hardcoded-secret').map((x) => x.severity));
  it('a PEM header in a comment, error text or a template filled in at run time', async () => {
    expect(await run('src/a.ts', `/** The key, with or without ${pem} lines. */\nconst x = 1;\n`)).toEqual([]);
    expect(await run('src/b.ts', `throw new Error('not a PEM ("${pem}")');\n`)).toEqual([]);
    expect(await run('src/c.ts', 'const pem = `' + pem + '\\n${body}\\n-----END ' + 'PRIVATE KEY-----`;\n')).toEqual([]);
  });
  it('a PEM header with a base64 body is still critical', async () => {
    expect(await run('src/d.ts', `const k = "${pem}\\n${'MIIEvQIBADANBgkqhkiG9w0BAQEFAASC'.repeat(2)}";\n`)).toEqual(['critical']);
  });
  it('a database URL assembled from format placeholders', async () => {
    expect(await run('app/db.py', 'url = f"postgresql://{user}:{password}@{host}:{port}/{db}"\n')).toEqual([]);
  });
  it('a localhost database URL in dev config is info, a remote one stays critical', async () => {
    const pw = 'Zk3' + 'pQ9vL2xW';
    expect(await run('alembic.ini', `sqlalchemy.url = postgresql://app:${pw}@localhost:5432/app\n`)).toEqual(['info']);
    expect(await run('alembic.ini', `sqlalchemy.url = postgresql://app:${pw}@db.internal.acme-prod.net:5432/app\n`)).toEqual(['critical']);
  });
  it('a Bearer header parameter is not a token', async () => {
    expect(await run('src/e.ts', 'const h = `Bearer resource_metadata="${url()}"`;\n')).toEqual([]);
  });
  it('a Firebase web key next to initializeApp is info, a key next to a Gemini client stays critical', async () => {
    const key = 'AI' + 'za' + 'SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q'.slice(0, 35);
    expect(await run('src/fb.ts', `import { initializeApp } from 'firebase/app';\nconst app = initializeApp({ apiKey: "${key}" });\n`)).toEqual([]);
    expect(await run('src/gm.ts', `import { GoogleGenerativeAI } from '@google/generative-ai';\nconst g = new GoogleGenerativeAI("${key}");\n`)).toEqual(['critical']);
  });
});

describe('py-eval-exec and xss-sink precision', () => {
  it('eval( / exec( in a docstring or comment is not a call', async () => {
    const py = '"""Collect results.\n\nThe old runner used exec(code) to load plugins.\n"""\n# do not call eval(x) here\nimport json\n';
    const f = await scanFiles({ 'ml/collect.py': py });
    expect(f.filter((x) => x.rule === 'py-eval-exec')).toEqual([]);
  });
  it('a real eval of request data is still critical', async () => {
    const f = await scanFiles({ 'app/views.py': 'from flask import request\n\ndef run():\n    return eval(request.args["expr"])\n' });
    expect(sev(f, 'py-eval-exec')).toEqual(['critical']);
  });
  it('innerHTML of process.env config or a single character is not user HTML', async () => {
    const f = await scanFiles({
      'src/a.tsx': "export function A() { return <script dangerouslySetInnerHTML={{ __html: `gtag('config', '${process.env.NEXT_PUBLIC_GA_ID || 'G-X'}')` }} />; }\n",
      'src/b.ts': 'export function badge(el: HTMLElement, name: string) { el.innerHTML = `<span>${name.charAt(0)}</span>`; }\n',
    });
    expect(sev(f, 'xss-sink').filter((s) => s === 'critical')).toEqual([]);
  });
  it('innerHTML of a request value is still critical', async () => {
    const f = await scanFiles({ 'src/c.js': "app.get('/x', (req, res) => { document.body.innerHTML = req.query.q; });\n" });
    expect(sev(f, 'xss-sink')).toContain('critical');
  });
});

describe('firebase rules: public intake and collection groups', () => {
  const rules = (body: string): string => `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n${body}\n  }\n}\n`;
  const open = (body: string): string[] => scanFirebaseRules('firestore.rules', rules(body)).filter((x) => x.rule === 'firebase-rules-open').map((x) => x.severity);
  it('anonymous create-only on an analytics collection is a warning, anonymous update stays critical', () => {
    const hits = open('    match /analytics/{id} {\n      allow create: if true;\n      allow read: if false;\n    }\n    match /orders/{id} {\n      allow create, update: if true;\n    }');
    expect(hits.sort()).toEqual(['critical', 'warning']);
  });
  it('anonymous create on a non-intake collection stays critical', () => {
    expect(open('    match /orders/{id} {\n      allow create: if true;\n    }')).toEqual(['critical']);
  });
  it('a collection-group read rule is not a recursive wildcard', () => {
    expect(open('    match /{path=**}/tiles/{id} {\n      allow read: if true;\n      allow write: if false;\n    }')).toEqual([]);
  });
  it('a real recursive open rule is still critical', () => {
    expect(open('    match /{document=**} {\n      allow read, write: if true;\n    }')).toEqual(['critical']);
  });
});

describe('analyzeSql ordering', () => {
  it('ignores a snapshot when migrations exist', () => {
    const res = analyzeSql(
      [
        { relPath: 'supabase/migrations/001.sql', source: TABLE },
        { relPath: 'supabase/schema_snapshot.sql', source: 'create table public.invoices (id uuid primary key);' },
      ],
      { supabase: true },
    );
    expect(res.rls.filter((i) => i.kind === 'missing')).toEqual([]);
  });
});
