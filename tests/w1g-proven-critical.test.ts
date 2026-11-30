import { scanFiles, byRule } from './w2-helpers';

const sev = (f: Awaited<ReturnType<typeof scanFiles>>, rule: string): string[] => byRule(f, rule).map((x) => x.severity);
const AUTH = { 'package.json': '{"dependencies":{"next":"14.0.0"}}', 'lib/auth.ts': "import NextAuth from 'next-auth';\nexport const getSessionUser = () => getServerSession();\n" };

describe('w1g: missing-auth-route needs proof', () => {
  it('critical: sensitive write, no guard, auth model elsewhere', async () => {
    const f = await scanFiles({
      ...AUTH,
      'app/api/items/[id]/route.ts': 'export async function DELETE(req: Request, { params }: any) {\n  await prisma.item.delete({ where: { id: params.id } });\n  return Response.json({ ok: true });\n}\n',
    });
    expect(sev(f, 'missing-auth-route')).toEqual(['critical']);
  });

  it('critical: no auth model anywhere but a public web service (no local-tool signal) with a sensitive delete', async () => {
    const f = await scanFiles({
      'package.json': AUTH['package.json'],
      'app/api/items/[id]/route.ts': 'export async function DELETE(req: Request, { params }: any) {\n  await prisma.item.delete({ where: { id: params.id } });\n  return Response.json({ ok: true });\n}\n',
    });
    expect(sev(f, 'missing-auth-route')).toEqual(['critical']);
  });

  it('warning: admin GET with nothing sensitive in the handler', async () => {
    const f = await scanFiles({ ...AUTH, 'app/api/admin/version/route.ts': 'export async function GET() { return Response.json({ v: 1 }); }\n' });
    expect(sev(f, 'missing-auth-route')).toEqual(['warning']);
  });

  it('no finding: page wrapped in a ProtectedRoute component', async () => {
    const f = await scanFiles({
      ...AUTH,
      'app/admin/new/page.tsx': "export default function P() { return <ProtectedRoute allow={['admin']}><Form /></ProtectedRoute>; }\n",
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });

  it('no finding: a layout that wraps its children in an auth guard covers the pages below it', async () => {
    const f = await scanFiles({
      ...AUTH,
      'app/admin/layout.tsx': 'export default function L({ children }: any) { return <AuthGuard role="admin">{children}</AuthGuard>; }\n',
      'app/admin/staff/page.tsx': 'export default function P() { return <div />; }\n',
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });

  it('no finding: withAuth() HOF around the handler', async () => {
    const f = await scanFiles({
      ...AUTH,
      'pages/api/admin/users.ts': 'export default withAuth(async function handler(req, res) { await db.user.deleteMany(); res.end(); });\n',
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });

  it('no finding: admin sign-in and error pages are public by nature', async () => {
    const f = await scanFiles({
      ...AUTH,
      'app/admin/login/page.tsx': 'export default function P() { return <form />; }\n',
      'app/admin/error/page.tsx': 'export default function P() { return <p>nope</p>; }\n',
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });

  it('no finding: middleware config.matcher with a session check covers /admin', async () => {
    const f = await scanFiles({
      ...AUTH,
      'middleware.ts': "export async function middleware(req: any) {\n  const token = await getToken({ req });\n  if (!token) return NextResponse.redirect(new URL('/login', req.url));\n}\nexport const config = { matcher: ['/admin/:path*'] };\n",
      'app/admin/dashboard/page.tsx': 'export default function P() { return <div />; }\n',
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });
});

describe('w1g: local tool with no auth model', () => {
  it('stays a warning for a desktop tool', async () => {
    const f = await scanFiles({
      'package.json': '{"dependencies":{"next":"14.0.0","electron":"30.0.0"}}',
      'app/api/items/[id]/route.ts': 'export async function DELETE(req: Request, { params }: any) {\n  await prisma.item.delete({ where: { id: params.id } });\n  return Response.json({ ok: true });\n}\n',
    });
    expect(sev(f, 'missing-auth-route')).toEqual(['warning']);
  });
});

describe('w1g: py-sql-fstring needs a request value or function parameter', () => {
  it('skips generated placeholders and table names read from the catalog', async () => {
    const f = await scanFiles({
      'db.py': [
        'def fetch_many(conn, ids):',
        '    marks = ",".join("?" * len(ids))',
        '    return conn.execute(f"SELECT * FROM docs WHERE id IN ({marks})", ids)',
        '',
        'def dump_all(conn):',
        '    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type=\'table\'"):',
        '        conn.execute(f"DELETE FROM {name}")',
        '',
      ].join('\n'),
    });
    expect(sev(f, 'py-sql-fstring')).not.toContain('critical');
    expect(byRule(f, 'py-sql-fstring')).toHaveLength(0);
  });

  it('warning when the hole is a value the code derived itself', async () => {
    const f = await scanFiles({
      'jobs.py': ['def purge(conn):', '    cutoff = compute_cutoff()', '    conn.execute(f"DELETE FROM jobs WHERE ts < {cutoff}")', ''].join('\n'),
    });
    expect(sev(f, 'py-sql-fstring')).toEqual(['warning']);
  });

  it('critical when a function parameter or request value is in the string', async () => {
    const f = await scanFiles({
      'repo.py': ['def find(conn, name):', '    return conn.execute(f"SELECT * FROM users WHERE name = \'{name}\'")', ''].join('\n'),
      'view.py': ['def search(request, conn):', '    q = request.args.get("q")', '    return conn.execute(f"SELECT * FROM users WHERE name = \'{q}\'")', ''].join('\n'),
    });
    expect(sev(f, 'py-sql-fstring')).toEqual(['critical', 'critical']);
  });
});

describe('w1g: path-traversal and xss-sink honour escaping / containment helpers', () => {
  it('python: a same-file containment helper guards the sink', async () => {
    const f = await scanFiles({
      'files.py': [
        'import os',
        'from flask import request, send_file',
        'BASE = "/srv/docs"',
        'def _inside_docs(p):',
        '    base = os.path.realpath(BASE)',
        '    return os.path.realpath(p).startswith(base + os.sep)',
        '@app.route("/download")',
        'def download():',
        '    name = request.args.get("name")',
        '    path = os.path.join(BASE, name)',
        '    if not _inside_docs(path):',
        '        return "no", 403',
        '    return send_file(path)',
        '',
      ].join('\n'),
    });
    expect(byRule(f, 'path-traversal')).toHaveLength(0);
  });

  it('python: still critical with no containment', async () => {
    const f = await scanFiles({
      'files.py': ['import os', 'from flask import request, send_file', '@app.route("/download")', 'def download():', '    name = request.args.get("name")', '    return send_file(os.path.join("/srv/docs", name))', ''].join('\n'),
    });
    expect(sev(f, 'path-traversal')).toEqual(['critical']);
  });

  it('js: a same-file helper that checks startsWith on the resolved path guards the sink', async () => {
    const f = await scanFiles({
      'server.js': [
        "const fs = require('fs'); const path = require('path');",
        "import fsx from 'fs';",
        'function resolveUnderRoot(p) { const full = path.resolve(ROOT, p); if (!full.startsWith(ROOT)) throw new Error("bad"); return full; }',
        "app.get('/file', (req, res) => {",
        '  const full = resolveUnderRoot(req.query.name);',
        '  res.send(fsx.readFileSync(full));',
        '});',
        '',
      ].join('\n'),
    });
    expect(byRule(f, 'path-traversal')).toHaveLength(0);
  });

  it('xss-sink: html built only from escaped values is skipped, raw user html still flagged', async () => {
    const f = await scanFiles({
      'app.js': [
        'const esc = (s) => String(s).replace(/[&<>"\']/g, (c) => "&#" + c.charCodeAt(0) + ";");',
        'function row(item) { el.innerHTML = `<li>${esc(item.name)}</li><li>${esc(item.note)}</li>`; }',
        'function raw(item) { el2.innerHTML = `<li>${item.name}</li>`; }',
        '',
      ].join('\n'),
    });
    expect(byRule(f, 'xss-sink').map((x) => x.line)).toEqual([3]);
  });
});

import { replayMigrations } from '../src/analysis/postgres/model';
import { analyzeSupabaseObjects } from '../src/analysis/postgres/deep';
import { analyzeRlsModel } from '../src/analysis/rls';

const model = (files: Array<[string, string]>) => replayMigrations(files.map(([relPath, source]) => ({ relPath, source })));
const objs = (files: Array<[string, string]>) => analyzeSupabaseObjects(model(files), { supabase: true }).map((i) => `${i.rule}:${i.severity}`);
const rlsOf = (files: Array<[string, string]>) => analyzeRlsModel(model(files), { supabase: true }).map((i) => `${i.kind}:${i.severity}`);
const ACCT = `create table public.accounts (id bigint primary key, user_id uuid not null, email text, balance int);
alter table public.accounts enable row level security;
create policy "own" on public.accounts for select to authenticated using ((select auth.uid()) = user_id);
create table public.leads (id bigint primary key, email text, user_id uuid);
alter table public.leads enable row level security;
`;
const def = (name: string, args: string, returns: string, body: string) =>
  `create function public.${name}(${args}) returns ${returns} language plpgsql security definer set search_path = public as $$ begin ${body} end; $$;`;

describe('w1g: security definer / RLS proof', () => {
  it('a definer function that checks is_admin() / has_role is not critical', () => {
    const r = objs([['supabase/migrations/001.sql', ACCT + def('wipe', 'p_user uuid', 'void', "if not public.is_admin() then raise exception 'no'; end if; delete from accounts where user_id = p_user;")]]);
    expect(r).not.toContain('security-definer-rls-bypass:critical');
    const r2 = objs([['supabase/migrations/001.sql', ACCT + def('wipe2', 'p_user uuid', 'void', "if not has_role(auth.uid(), 'admin') then raise exception 'no'; end if; delete from accounts where user_id = p_user;")]]);
    expect(r2.filter((x) => x.startsWith('security-definer-rls-bypass'))).toEqual([]);
  });

  it('an insert-only lead capture RPC is info; one that also reads or deletes stays critical', () => {
    const cap = objs([['supabase/migrations/001.sql', ACCT + def('capture_lead', 'p_email text', 'void', 'insert into leads (email) values (p_email);')]]);
    expect(cap).toContain('security-definer-rls-bypass:info');
    expect(cap).not.toContain('security-definer-rls-bypass:critical');
    const wipe = objs([['supabase/migrations/001.sql', ACCT + def('purge_acct', 'p_user uuid', 'void', 'delete from accounts where user_id = p_user;')]]);
    expect(wipe).toContain('security-definer-rls-bypass:critical');
  });

  it('a policy dropped by a migration is not live when a setup script outside migrations/ creates it', () => {
    const base = 'create table public.customers (id bigint primary key, email text);\nalter table public.customers enable row level security;\n';
    const kept = rlsOf([['supabase/setup.sql', base + 'create policy "open" on public.customers for all using (true);']]);
    expect(kept).toContain('permissive:critical');
    const dropped = rlsOf([
      ['supabase/migrations/002_secure.sql', 'drop policy if exists "open" on public.customers;\ncreate policy "own" on public.customers for select to authenticated using ((select auth.uid()) = id::text::uuid);'],
      ['supabase/setup.sql', base + 'create policy "open" on public.customers for all using (true);'],
    ]);
    expect(dropped.some((x) => x.startsWith('permissive'))).toBe(false);
  });

  it('a public read of a directory table is a warning, not critical', () => {
    const r = rlsOf([['supabase/migrations/001.sql', 'create table public.salons (id bigint primary key, owner_id uuid, name text, phone text);\nalter table public.salons enable row level security;\ncreate policy "all read" on public.salons for select using (true);']]);
    expect(r).toEqual(['permissive:warning']);
    const priv = rlsOf([['supabase/migrations/001.sql', 'create table public.customer_profiles (id bigint primary key, user_id uuid, email text, phone text);\nalter table public.customer_profiles enable row level security;\ncreate policy "all read" on public.customer_profiles for select using (true);']]);
    expect(priv).toEqual(['permissive:critical']);
  });
});

describe('w1g: edge-function-no-auth honours a shared-secret compare', () => {
  const fnSrc = (guard: string) =>
    [
      "import { createClient } from 'npm:@supabase/supabase-js@2';",
      'Deno.serve(async (req) => {',
      guard,
      "  const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);",
      "  const { id } = await req.json();",
      "  await sb.from('orders').update({ status: 'paid' }).eq('id', id);",
      "  return new Response('ok');",
      '});',
      '',
    ].join('\n');
  it('token compared with a secret env var is auth', async () => {
    const f = await scanFiles({
      'supabase/functions/mark-paid/index.ts': fnSrc("  const tok = req.headers.get('x-job-token');\n  const expected = Deno.env.get('JOB_TOKEN');\n  if (tok !== expected) return new Response('no', { status: 401 });"),
    });
    expect(byRule(f, 'edge-function-no-auth')).toHaveLength(0);
  });
  it('no check at all still flagged', async () => {
    const f = await scanFiles({ 'supabase/functions/mark-paid/index.ts': fnSrc('') });
    expect(byRule(f, 'edge-function-no-auth')).toHaveLength(1);
  });
});

describe('w1g: sample secrets and validated NoSQL filters', () => {
  const stripe = 'sk_' + 'live_' + 'x'.repeat(24);
  it('a dummy key or mock JWT in test code is info; a plausible key in app code stays critical', async () => {
    const f = await scanFiles({
      'e2e/fixtures/mock.ts': `export const tok = '${'eyJhbGciOiJIUzI1NiJ9' + '.' + 'eyJzdWIiOiIxMjM0NTY3ODkwIn0' + '.' + 'abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG'}';\n`,
      'src/__tests__/pay.test.ts': `const key = '${'sk_' + 'live_' + 'Q7vK2mPz9XrT4wLb8NcYtest'}';\n`,
      'src/pay.ts': `const key = '${'sk_' + 'live_' + 'Q7vK2mPz9XrT4wLb8NcY3hJd'}';\n`,
    });
    const s = byRule(f, 'hardcoded-secret').map((x) => `${x.file}:${x.severity}`).sort();
    expect(s).toEqual(['e2e/fixtures/mock.ts:info', 'src/__tests__/pay.test.ts:info', 'src/pay.ts:critical']);
    void stripe;
  });

  it('nosql: a zod / joi validated body is skipped, a raw body still warns', async () => {
    const f = await scanFiles({
      'package.json': '{"dependencies":{"mongoose":"8.0.0","express":"4.18.0"}}',
      'routes/a.js': ["const mongoose = require('mongoose'); const User = mongoose.model('User', new mongoose.Schema({}));", "router.post('/login', validate(loginSchema), async (req, res) => {", '  const u = await User.findOne({ email: req.body.email });', '  res.json(u);', '});', ''].join('\n'),
      'routes/b.js': ["const mongoose = require('mongoose'); const User = mongoose.model('User', new mongoose.Schema({}));", "router.post('/login2', async (req, res) => {", '  const { email } = loginSchema.parse(req.body);', '  const u = await User.findOne({ email: req.body.email });', '  res.json(u);', '});', ''].join('\n'),
      'routes/c.js': ["const mongoose = require('mongoose'); const User = mongoose.model('User', new mongoose.Schema({}));", "router.post('/login3', async (req, res) => {", '  const u = await User.findOne({ email: req.body.email });', '  res.json(u);', '});', ''].join('\n'),
    });
    expect(byRule(f, 'nosql-injection').map((x) => x.file)).toEqual(['routes/c.js']);
  });
});

describe('w1g: toml verify_jwt=false function with a shared-secret compare', () => {
  it('is not flagged when a header is compared with a secret env var held in a variable', async () => {
    const f = await scanFiles({
      'supabase/config.toml': 'project_id = "demo"\n\n[functions.agent-tools]\nverify_jwt = false\n',
      'supabase/functions/agent-tools/index.ts': [
        "import { createClient } from 'npm:@supabase/supabase-js@2';",
        'Deno.serve(async (req) => {',
        "  const secret = req.headers.get('x-agent-secret');",
        "  const expectedSecret = Deno.env.get('AGENT_SECRET');",
        "  if (!expectedSecret || secret !== expectedSecret) return new Response('no', { status: 401 });",
        "  const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);",
        "  await sb.from('jobs').update({ done: true }).eq('id', 1);",
        "  return new Response('ok');",
        '});',
        '',
      ].join('\n'),
    });
    expect(byRule(f, 'edge-function-no-auth')).toHaveLength(0);
  });
});

describe('w1g: definer functions that only ask "does an admin exist" are not caller checks', () => {
  it('stays critical when the body calls check_admin_exists() and then writes', () => {
    const r = objs([['supabase/migrations/001.sql', ACCT + def('claim_admin', 'p_user uuid', 'void', 'if public.check_admin_exists() then return; end if; delete from accounts where user_id = p_user;')]]);
    expect(r).toContain('security-definer-rls-bypass:critical');
  });
});

describe('w1g: calling an API with a secret is not comparing a caller token with it', () => {
  it('a function that only sends Bearer ${apiKey} outward is still unauthenticated', async () => {
    const f = await scanFiles({
      'supabase/functions/ask-ai/index.ts': [
        "import { createClient } from 'npm:@supabase/supabase-js@2';",
        'Deno.serve(async (req) => {',
        "  const openAIApiKey = Deno.env.get('OPENAI_API_KEY');",
        "  const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);",
        "  const { q } = await req.json();",
        "  await fetch('https://api.example.com/v1', { headers: { Authorization: `Bearer ${openAIApiKey}` }, body: q });",
        "  await sb.from('answers').insert({ q });",
        "  return new Response('ok');",
        '});',
        '',
      ].join('\n'),
    });
    expect(byRule(f, 'edge-function-no-auth')).toHaveLength(1);
  });
});

import { comparesSecretEnv } from '../src/analysis/vuln/secretCompare';
describe('w1g: comparesSecretEnv', () => {
  it('only a real comparison with the secret counts', () => {
    expect(comparesSecretEnv("const s = Deno.env.get('CRON_SECRET'); if (t !== s) return;")).toBe(true);
    expect(comparesSecretEnv("if (req.headers.get('x-k') !== Deno.env.get('WEBHOOK_TOKEN')) return;")).toBe(true);
    expect(comparesSecretEnv("const k = Deno.env.get('OPENAI_API_KEY'); if (k === undefined) throw new Error('x');")).toBe(false);
    expect(comparesSecretEnv("const k = Deno.env.get('OPENAI_API_KEY'); fetch(u, { headers: { a: `Bearer ${k}` } });")).toBe(false);
  });
});

describe('w1g: next-auth withAuth middleware', () => {
  it('its config.matcher covers the admin pages', async () => {
    const f = await scanFiles({
      ...AUTH,
      'src/middleware.ts': "import { withAuth } from 'next-auth/middleware';\nexport default withAuth(function middleware(req) {}, { callbacks: { authorized: ({ token }) => !!token } });\nexport const config = { matcher: ['/admin/:path*'] };\n",
      'src/app/admin/dashboard/page.tsx': 'export default function P() { return <div />; }\n',
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });
});
