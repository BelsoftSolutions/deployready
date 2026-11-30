import { scanFiles, scanTrackedFiles, byRule } from './w2-helpers';
import { allInterpolationsLiteralBacked } from '../src/analysis/literalGuards';

const sev = (f: Awaited<ReturnType<typeof scanFiles>>, rule: string): string[] => byRule(f, rule).map((x) => x.severity);
const lit = (src: string, lineNo: number): boolean => allInterpolationsLiteralBacked(src, src.split('\n')[lineNo - 1]!);

describe('w1f: sql-injection builds from literals are not injection', () => {
  it('placeholder lists made only of ?', () => {
    const src = [
      "const placeholders = ids.map(() => '?').join(',');",
      'await db.runAsync(`UPDATE t SET a = ? WHERE id IN (${placeholders})`, [x, ...ids]);',
      "await db.run(`DELETE FROM t WHERE id IN (${ids.map(() => '?').join(', ')})`, ids);",
      "await db.run(`DELETE FROM t WHERE id IN (${'?'.repeat(ids.length).split('').join(',')})`, ids);",
      "const rows = chunk.map(() => '(?, ?, ?)').join(', ');",
      'await db.run(`INSERT INTO t (a, b, c) VALUES ${rows}`, chunk.flat());',
      "const pg = ids.map((_, i) => `$${i + 1}`).join(',');",
      'await db.query(`SELECT * FROM t WHERE id IN (${pg})`, ids);',
    ].join('\n');
    for (const n of [2, 3, 4, 6, 8]) expect(lit(src, n)).toBe(true);
  });

  it('a list that is not made of placeholders stays unsafe', () => {
    const src = ["const ph = ids.map((id) => `'${id}'`).join(',');", 'await db.run(`DELETE FROM t WHERE id IN (${ph})`);'].join('\n');
    expect(lit(src, 2)).toBe(false);
  });

  it('SET lists from literal pushes, allowlisted loops and Object.keys of a literal-keyed object', () => {
    const src = [
      'async function a(id, name, color) {',
      '  const sets = [];',
      '  const params = [];',
      "  if (name !== undefined) { sets.push('name = ?'); params.push(name); }",
      "  if (color !== undefined) { sets.push('color = ?'); params.push(color); }",
      '  await pool.query(`UPDATE tags SET ${sets.join(", ")} WHERE id = ?`, params);',
      '}',
      'async function b(id, updates) {',
      "  const allowed = ['title', 'status'];",
      '  const fields = [];',
      '  for (const f of allowed) { if (updates[f] !== undefined) fields.push(`${f} = ?`); }',
      '  await pool.query(`UPDATE t SET ${fields.join(", ")} WHERE id = ?`, []);',
      '}',
      'async function c(ids, updates) {',
      "  const allowed = ['status'];",
      '  const picked = {};',
      '  for (const k of allowed) picked[k] = updates[k];',
      '  const clause = Object.keys(picked).map((k) => `${k} = ?`).join(", ");',
      '  await pool.query(`UPDATE t SET ${clause} WHERE id IN (?)`, [ids]);',
      '}',
    ].join('\n');
    expect(lit(src, 6)).toBe(true);
    expect(lit(src, 12)).toBe(true);
    expect(lit(src, 19)).toBe(true);
  });

  it('column names from the request body stay unsafe', () => {
    const src = [
      'async function a(id, body) {',
      '  const fields = [];',
      '  for (const key of Object.keys(body)) fields.push(`${key} = ?`);',
      '  await pool.query(`UPDATE t SET ${fields.join(", ")} WHERE id = ?`, []);',
      '}',
    ].join('\n');
    expect(lit(src, 4)).toBe(false);
    const src2 = ["const fields = ['a = ?'];", 'fields.push(`${req.body.col} = ?`);', 'await pool.query(`UPDATE t SET ${fields.join(", ")}`);'].join('\n');
    expect(lit(src2, 3)).toBe(false);
  });

  it('the same const name declared in several functions', () => {
    const src = [
      'async function a(isMine) {',
      "  const filter = isMine ? ' AND owner = ?' : '';",
      '  return pool.query(`SELECT * FROM t WHERE 1=1${filter}`);',
      '}',
      'async function b(role) {',
      "  const filter = role !== 'admin' ? ' AND owner = ?' : '';",
      '  return pool.query(`SELECT * FROM u WHERE 1=1${filter}`);',
      '}',
    ].join('\n');
    expect(lit(src, 3)).toBe(true);
    expect(lit(src, 7)).toBe(true);
  });
});

describe('w1f: sql-injection severity needs input', () => {
  it('request value or function parameter in the string: critical', async () => {
    const f = await scanFiles({
      'routes/a.js': "router.get('/u/:id', async (req, res) => { res.json(await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)); });\n",
      'models/b.js': 'async function find(name) {\n  return db.query(`SELECT * FROM users WHERE name = \'${name}\'`);\n}\nmodule.exports = { find };\n',
    });
    expect(sev(f, 'sql-injection')).toEqual(['critical', 'critical']);
  });

  it('a value computed from program state only: warning', async () => {
    const f = await scanFiles({
      'jobs/report.js': 'async function n() {\n  const since = Date.now() - 86400000;\n  return db.query(`SELECT COUNT(*) FROM events WHERE created_at > ${since}`);\n}\nmodule.exports = { n };\n',
    });
    expect(sev(f, 'sql-injection')).toEqual(['warning']);
  });
});

describe('w1f: missing-auth-route behind an auth layout', () => {
  const layout = [
    "import { redirect } from 'next/navigation';",
    "import { auth } from '@/lib/auth';",
    'export default async function L({ children }: any) {',
    '  const session = await auth();',
    "  if (!session) redirect('/login');",
    '  return children;',
    '}',
    '',
  ].join('\n');
  const pkg = JSON.stringify({ dependencies: { next: '14.0.0', 'next-auth': '4.0.0' } });

  it('does not flag an admin page under a route-group layout that redirects', async () => {
    const f = await scanFiles({
      'package.json': pkg,
      'src/app/(admin)/layout.tsx': layout,
      'src/app/(admin)/admin/fonts/page.tsx': 'export default function P() { return <div />; }\n',
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });

  it('still flags an admin route handler (a layout does not wrap it) and a page with no layout check', async () => {
    const f = await scanFiles({
      'package.json': pkg,
      'src/app/(admin)/layout.tsx': layout,
      'src/app/(admin)/api/admin/purge/route.ts': 'export async function DELETE() { return Response.json({}); }\n',
      'src/app/(open)/admin/page.tsx': 'export default function P() { return <div />; }\n',
      'src/app/(open)/layout.tsx': 'export default function L({ children }: any) { return children; }\n',
    });
    expect(byRule(f, 'missing-auth-route').map((x) => x.file).sort()).toEqual(['src/app/(admin)/api/admin/purge/route.ts', 'src/app/(open)/admin/page.tsx']);
  });
});

describe('w1f: next-public-secret / open-redirect / ssrf', () => {
  it('env var names listed as strings are not reads', async () => {
    const f = await scanFiles({ 'src/lib/p.ts': "export const need = ['VITE_ACME_LOGIN', 'VITE_ACME_PASSWORD', 'ACME_API_KEY'];\n" });
    expect(byRule(f, 'next-public-secret')).toHaveLength(0);
  });

  it('an env read through an indexed access still counts', async () => {
    const f = await scanFiles({ 'src/lib/p.ts': "export const k = import.meta.env['VITE_ACME_SECRET_KEY'];\nexport const j = import.meta.env.VITE_ACME_SECRET_KEY;\n" });
    expect(byRule(f, 'next-public-secret').length).toBeGreaterThanOrEqual(1);
  });

  it('python redirect built from reverse() and urlencode() is fine; a user next= is not', async () => {
    const ok = await scanFiles({
      'v.py': [
        'from urllib.parse import urlencode',
        'from django.shortcuts import redirect',
        'from django.urls import reverse',
        'def view(request, slug):',
        "    q = {'q': request.POST.get('q')}",
        "    target = reverse('a:list', kwargs={'slug': slug})",
        "    target = f'{target}?{urlencode(q)}'",
        '    return redirect(target)',
        '',
      ].join('\n'),
    });
    expect(byRule(ok, 'open-redirect')).toHaveLength(0);
    const bad = await scanFiles({
      'v.py': ['from django.shortcuts import redirect', 'def view(request):', "    nxt = request.GET.get('next')", '    return redirect(nxt)', ''].join('\n'),
    });
    expect(byRule(bad, 'open-redirect')).toHaveLength(1);
  });

  it('ssrf: fixed host with the user value only in a query parameter', async () => {
    const f = await scanFiles({
      'fn/index.ts': [
        "const BASE = 'https://api.words.test/words';",
        'Deno.serve(async (req: Request) => {',
        "  let term = '';",
        "  if (req.method === 'GET') {",
        '    const url = new URL(req.url);',
        "    term = url.searchParams.get('term') ?? '';",
        '  }',
        '  const url = new URL(BASE);',
        "  url.searchParams.set('ml', term);",
        '  const r = await fetch(url.toString());',
        '  return new Response(await r.text());',
        '});',
        '',
      ].join('\n'),
    });
    expect(byRule(f, 'ssrf')).toHaveLength(0);
  });

  it('ssrf: a host prefix without a trailing slash is not safe', async () => {
    const f = await scanFiles({
      'api/p.ts': "export default async function h(req: any, res: any) {\n  const rest = (req.url ?? '').replace(/^\\/api\\/p/, '');\n  const r = await fetch(`https://data.example.com${rest}`);\n  res.send(await r.text());\n}\n",
    });
    expect(sev(f, 'ssrf')).toEqual(['critical']);
  });
});

describe('w1f: not-deployed and fixture classes', () => {
  it('tls-verification-disabled and yaml.load in standalone scripts are warnings', async () => {
    const f = await scanFiles({
      'scripts/seed.cjs': "const { Pool } = require('pg');\nnew Pool({ ssl: { rejectUnauthorized: false } });\n",
      'scripts/tools/check.py': 'import yaml\ndef load(p):\n    return yaml.load(open(p), Loader=MyLoader)\n',
      'src/db.js': "const { Pool } = require('pg');\nmodule.exports = new Pool({ ssl: { rejectUnauthorized: false } });\n",
    });
    expect(byRule(f, 'tls-verification-disabled').map((x) => `${x.file}:${x.severity}`).sort()).toEqual(['scripts/seed.cjs:warning', 'src/db.js:critical']);
    expect(sev(f, 'py-yaml-load')).toEqual(['warning']);
  });

  it('a mock JWT with a stub signature is not a hardcoded secret', async () => {
    const real = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEiLCJyb2xlIjoiYXV0aGVudGljYXRlZCJ9.' + 'Ab3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5bC7dE9f';
    const f = await scanFiles({
      'e2e/mocks.ts': "const a = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEiLCJyb2xlIjoiYXV0aGVudGljYXRlZCJ9.signature';\n",
      'src/real.ts': `const b = '${real}';\n`,
    });
    expect(byRule(f, 'hardcoded-secret').map((x) => x.file)).toEqual(['src/real.ts']);
  });

  it('cors origin reflection in a development-only branch is info', async () => {
    const f = await scanFiles({
      'app/api/route.ts': [
        'export async function OPTIONS(request: Request) {',
        "  const origin = request.headers.get('origin');",
        '  const headers = new Headers();',
        "  if (process.env.NODE_ENV === 'development') {",
        "    if (origin) headers.set('Access-Control-Allow-Origin', origin);",
        '  }',
        "  headers.set('Access-Control-Allow-Credentials', 'true');",
        '  return new Response(null, { headers });',
        '}',
        '',
      ].join('\n'),
      'app/api/prod/route.ts': [
        'export async function OPTIONS(request: Request) {',
        "  const origin = request.headers.get('origin');",
        '  const headers = new Headers();',
        "  if (origin) headers.set('Access-Control-Allow-Origin', origin);",
        "  headers.set('Access-Control-Allow-Credentials', 'true');",
        '  return new Response(null, { headers });',
        '}',
        '',
      ].join('\n'),
    });
    expect(byRule(f, 'cors-reflected-origin').map((x) => `${x.file}:${x.severity}`).sort()).toEqual(['app/api/prod/route.ts:critical', 'app/api/route.ts:info']);
  });

  it('path constants named like a secret are not secrets', async () => {
    const f = await scanFiles({ 'scripts/s.cjs': "const TOKENS_JSON_PATH = 'assets/design-tokens.json';\nconst SECRET_FILE = './secrets/store.json';\n" });
    expect(byRule(f, 'possible-hardcoded-secret')).toHaveLength(0);
  });

  it('AI-tool folders and esc() sanitized html', async () => {
    const f = await scanFiles({
      '.claude/skills/x/live.js': 'document.body.innerHTML = location.hash.slice(1);\n',
      'src/print.ts': "export function show(w: Window, name: string) {\n  const esc = (s: string) => s;\n  w.document.body.innerHTML = '<b>' + esc(name) + '</b>';\n}\n",
    });
    expect(byRule(f, 'xss-sink').map((x) => `${x.file}:${x.severity}`)).toEqual(['.claude/skills/x/live.js:info']);
  });
});

describe('w1f: env-not-ignored for placeholder / publishable files', () => {
  it('a tracked .env with only public Supabase keys and ids, and a placeholder .env.production, are warnings', async () => {
    const f = await scanTrackedFiles({
      '.env': 'VITE_SUPABASE_PROJECT_ID="mnjlywe0abcdef123456"\nVITE_SUPABASE_PUBLISHABLE_KEY="sb_publishable_' + 'a'.repeat(24) + '"\nSUPABASE_URL="https://abc.supabase.co"\n',
      '.env.production': 'DB_PASSWORD=请修改为随机强密码\nDB_NAME=task_db\nJWT_SECRET=请修改为随机字符串\nJWT_EXPIRES_IN=7d\n',
      'a.js': 'x\n',
    });
    expect(byRule(f, 'env-not-ignored').map((x) => x.severity)).toEqual(['warning', 'warning']);
  });

  it('a tracked .env with a real secret stays critical', async () => {
    const f = await scanTrackedFiles({ '.env': 'JWT_SECRET=' + 'q9Zx'.repeat(8) + '\n', 'a.js': 'x\n' });
    expect(sev(f, 'env-not-ignored')).toEqual(['critical']);
  });
});
