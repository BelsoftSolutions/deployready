import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { replayMigrations } from '../src/analysis/postgres/model';
import { analyzeSupabaseObjects } from '../src/analysis/postgres/deep';
import { analyzeRlsModel } from '../src/analysis/rls';
import { classifyBucket } from '../src/analysis/postgres/sensitivity';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

const FILE = 'supabase/migrations/001.sql';
const model = (sql: string) => replayMigrations([{ relPath: FILE, source: sql }]);
const objects = (sql: string) => analyzeSupabaseObjects(model(sql), { supabase: true }).map((i) => `${i.rule}:${i.severity}`);
const rls = (sql: string) => analyzeRlsModel(model(sql), { supabase: true }).map((i) => `${i.kind}:${i.severity}`);

const INV = `create table public.invoices (id bigint primary key, user_id uuid not null, email text, amount int, share_token text);
alter table public.invoices enable row level security;
create policy "own" on public.invoices for select to authenticated using ((select auth.uid()) = user_id);
`;
const fn = (sig: string, returns: string, body: string, name = 'f') =>
  `create function public.${name}(${sig}) returns ${returns} language plpgsql security definer set search_path = public as $$ begin ${body} end; $$;`;

describe('w1d: security-definer-rls-bypass severity', () => {
  it('keeps critical for a user-id parameter or private columns', () => {
    expect(objects(INV + fn('p_user_id uuid', 'jsonb', 'return (select to_jsonb(i) from invoices i where i.user_id = p_user_id);'))).toContain('security-definer-rls-bypass:critical');
    expect(objects(INV + fn('', 'table(user_id uuid, total_payments bigint)', 'return query select user_id, sum(amount) from invoices group by 1;'))).toContain('security-definer-rls-bypass:critical');
    expect(objects(INV + fn('p_user_id uuid, p_amount int', 'void', 'insert into invoices (user_id, amount) values (p_user_id, p_amount);'))).toContain('security-definer-rls-bypass:critical');
  });
  it('is a warning for token-gated, public-column and aggregate functions', () => {
    expect(objects(INV + fn('_token text', 'table(id bigint, amount int)', 'return query select id, amount from invoices where share_token = _token;'))).toEqual(['security-definer-rls-bypass:warning']);
    expect(objects(INV + fn('_user_id uuid', 'table(user_id uuid, name text)', 'return query select user_id, email from invoices where user_id = _user_id;', 'get_public_profile'))).toEqual(['security-definer-rls-bypass:warning']);
    expect(objects(INV + fn('_username text', 'table(user_id uuid, name text)', 'return query select user_id, email from invoices where email = _username;'))).toEqual(['security-definer-rls-bypass:warning']);
    expect(objects(INV + fn('', 'table(n bigint)', 'return query select count(*) from invoices;'))).toEqual(['security-definer-rls-bypass:warning']);
    // a lookup by person / tenant id is critical even when the columns look harmless; so is a no-input write
    expect(objects(INV + fn('_user_id uuid', 'table(done boolean)', 'return query select true from invoices where user_id = _user_id;'))).toEqual(['security-definer-rls-bypass:critical']);
    expect(objects(INV + fn('_tenant_id uuid', 'table(n bigint)', 'return query select count(*) from invoices where user_id = _tenant_id;'))).toEqual(['security-definer-rls-bypass:critical']);
    expect(objects(INV + fn('', 'void', 'delete from invoices where amount = 0;'))).toEqual(['security-definer-rls-bypass:critical']);
  });
  it('a write that takes a secret token is still gated', () => {
    expect(objects(INV + fn('_token text', 'void', 'update invoices set amount = 0 where share_token = _token;'))).toEqual(['security-definer-rls-bypass:warning']);
  });
});

describe('w1d: view-rls-bypass severity', () => {
  it('aggregate views are warnings; views with private columns or select * stay critical', () => {
    expect(objects(INV + 'create view public.v as select amount, count(*) as n from public.invoices group by amount;')).toEqual(['view-rls-bypass:warning']);
    expect(objects(INV + 'create view public.v as select id, email from public.invoices;')).toEqual(['view-rls-bypass:critical']);
    expect(objects(INV + 'create view public.v as select * from public.invoices;')).toEqual(['view-rls-bypass:critical']);
    expect(objects(INV + 'create view public.v as select user_id, sum(amount) as total from public.invoices group by user_id;')).toEqual(['view-rls-bypass:critical']);
  });
});

describe('w1d: sensitivity tweaks', () => {
  it('email-assets is not a private bucket; invoice-exports still is', () => {
    expect(classifyBucket('email-assets', {}).level).toBe('unknown');
    expect(classifyBucket('invoice-exports', {}).level).toBe('sensitive');
    expect(classifyBucket('kyc-images', {}).level).toBe('sensitive');
  });
  it('a settings singleton with an open read is a warning, a profiles table with email is critical', () => {
    const cfg = 'create table public.wallet_settings (id int primary key, expiry_days int);\nalter table public.wallet_settings enable row level security;\ncreate policy "all" on public.wallet_settings for select using (true);';
    expect(rls(cfg)).toEqual(['permissive:warning']);
    const prof = 'create table public.profiles (user_id uuid primary key, email text);\nalter table public.profiles enable row level security;\ncreate policy "all" on public.profiles for select using (true);';
    expect(rls(prof)).toEqual(['permissive:critical']);
  });
  it('a table the migrations never create is not judged by Realtime', () => {
    expect(objects('alter publication supabase_realtime add table public.ghost;')).toEqual([]);
    expect(objects('create table public.messages (id int primary key, user_id uuid);\nalter publication supabase_realtime add table public.messages;')).toContain('realtime-table-exposed:critical');
  });
});

function project(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w1d-'));
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), content);
  }
  return dir;
}
const rule = async (dir: string, name: string) => (await VulnerabilityDetector.scan(dir)).filter((f) => f.rule === name);
const SQL = 'create table public.orders (id uuid primary key, user_id uuid not null, email text);\n';

describe('w1d: rls-not-enabled needs a Supabase client', () => {
  it('Drizzle + postgres driver + an unused supabase-js dependency: info', async () => {
    const dir = project({
      'package.json': JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0', 'drizzle-orm': '^0.33.0', postgres: '^3.0.0' } }),
      'db/migrations/0000_init.sql': SQL,
      'db/db.ts': 'import postgres from "postgres"; export const client = postgres(process.env.DATABASE_URL!);\n',
    });
    expect((await rule(dir, 'rls-not-enabled')).map((f) => f.severity)).toEqual(['info']);
  });
  it('the same project that really imports supabase-js stays critical', async () => {
    const dir = project({
      'package.json': JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0', 'drizzle-orm': '^0.33.0', postgres: '^3.0.0' } }),
      'db/migrations/0000_init.sql': SQL,
      'lib/supabase.ts': 'import { createClient } from "@supabase/supabase-js"; export const sb = createClient(process.env.URL!, process.env.KEY!);\n',
    });
    expect((await rule(dir, 'rls-not-enabled')).map((f) => f.severity)).toEqual(['critical']);
  });
  it('SQL that grants to anon / authenticated counts as a Supabase API', async () => {
    const dir = project({
      'package.json': JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0', pg: '^8.0.0' } }),
      'db/migrations/0000_init.sql': SQL + 'grant select on public.orders to authenticated;\n',
      'app.ts': 'export const x = 1;\n',
    });
    expect((await rule(dir, 'rls-not-enabled')).map((f) => f.severity)).toEqual(['critical']);
  });
});

function git(dir: string, ...args: string[]): void {
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd: dir, stdio: 'ignore' });
}

describe('w1d: env-not-ignored only critical for real secrets', () => {
  const committed = async (env: string) => {
    const dir = project({ '.env': env, 'a.js': 'x\n' });
    git(dir, 'init');
    git(dir, 'add', '-f', '.env', 'a.js');
    git(dir, 'commit', '-m', 'init');
    return (await rule(dir, 'env-not-ignored')).map((f) => f.severity);
  };
  it('publishable / VITE_ values and placeholders: warning', async () => {
    expect(await committed('VITE_SUPABASE_URL=https://abc.supabase.co\nVITE_SUPABASE_PUBLISHABLE_KEY=sb_publishable_abcdefghijklmnop\nNEXT_PUBLIC_API_URL=https://api.example.test\n')).toEqual(['warning']);
    expect(await committed('HOST=0.0.0.0\nLOG_FILE=logs/app.log\nSESSION_SECRET=change_this_to_a_random_string\nOPENAI_API_KEY=your_openai_api_key_here\n')).toEqual(['warning']);
  });
  it('a real secret or a service-role key stays critical', async () => {
    expect(await committed('DB_PASSWORD=hunter2hunter2\n')).toEqual(['critical']);
    expect(await committed('VITE_SERVICE_ROLE_KEY=' + 'x'.repeat(8) + 'y'.repeat(30) + '1\n')).toEqual(['critical']);
    expect(await committed('NEXT_PUBLIC_TOKEN=' + 'sk_' + 'live_' + 'a1b2c3d4'.repeat(4) + '\n')).toEqual(['critical']);
  });
});

describe('w1d: line rules', () => {
  it('next-public-secret skips type declarations and commented-out use, not real use', async () => {
    const decl = project({ 'src/vite-env.d.ts': 'interface ImportMetaEnv {\n  readonly VITE_OPENAI_API_KEY: string\n}\n', 'src/a.ts': '// const k = import.meta.env.VITE_OPENAI_API_KEY;\nexport const a = 1;\n' });
    expect(await rule(decl, 'next-public-secret')).toEqual([]);
    const used = project({ 'src/a.ts': 'const k = import.meta.env.VITE_OPENAI_API_KEY;\nexport const a = k;\n' });
    expect((await rule(used, 'next-public-secret')).length).toBe(1);
  });
  it('tls-verification-disabled skips a dev-guarded branch, not an unguarded one', async () => {
    const guarded = project({ 'a.ts': "import https from 'https';\nexport function f() {\n  if (import.meta.env.DEV) {\n    return new https.Agent({ rejectUnauthorized: false });\n  }\n  return new https.Agent();\n}\n" });
    expect(await rule(guarded, 'tls-verification-disabled')).toEqual([]);
    const prodGuard = project({ 'a.ts': "import https from 'https';\nexport function f() {\n  if (process.env.NODE_ENV === 'production') {\n    return new https.Agent({ rejectUnauthorized: false });\n  }\n}\n" });
    expect((await rule(prodGuard, 'tls-verification-disabled')).length).toBe(1);
    const bare = project({ 'a.ts': "import https from 'https';\nexport const a = new https.Agent({ rejectUnauthorized: false });\n" });
    expect((await rule(bare, 'tls-verification-disabled')).length).toBe(1);
  });
  it('cors-reflected-origin: preflight-only reflection behind an allowlist is info; a global reflection stays critical', async () => {
    const pre = project({
      'server.js':
        "const cors = require('cors');\nconst allowed = ['https://a.test'];\napp.use(cors({ origin: allowed, credentials: true }));\napp.options('/x', (req, res) => {\n  res.header('Access-Control-Allow-Origin', req.headers.origin);\n  res.header('Access-Control-Allow-Credentials', 'true');\n  res.sendStatus(200);\n});\n",
    });
    expect((await rule(pre, 'cors-reflected-origin')).map((f) => f.severity)).toEqual(['info']);
    const all = project({ 'server.js': "app.use((req, res, next) => {\n  res.header('Access-Control-Allow-Origin', req.headers.origin);\n  res.header('Access-Control-Allow-Credentials', 'true');\n  next();\n});\n" });
    expect((await rule(all, 'cors-reflected-origin')).map((f) => f.severity)).toEqual(['critical']);
  });
});

describe('w1d: missing-auth-route', () => {
  const honoRoute = "import { handle } from '@hono/vercel';\nimport { app } from '../../../api';\nconst handler = handle(app);\nexport { handler as GET, handler as DELETE };\n";
  const pkg = JSON.stringify({ dependencies: { next: '14.0.0', hono: '4.0.0' } });
  it('a Hono catch-all behind an auth middleware is not reported; without any auth it still is', async () => {
    const withAuth = project({
      'package.json': pkg,
      'app/api/[[...route]]/route.ts': honoRoute,
      'api/index.ts': "import { Hono } from 'hono';\nexport const app = new Hono();\napp.use('/items/*', requireSession);\n",
      'api/session.ts': "import { createMiddleware } from 'hono/factory';\nexport const requireSession = createMiddleware(async (c, next) => { if (!c.req.header('x-session')) return c.json({}, 401); await next(); });\n",
    });
    expect(await rule(withAuth, 'missing-auth-route')).toEqual([]);
    const noAuth = project({ 'package.json': pkg, 'app/api/[[...route]]/route.ts': honoRoute, 'api/index.ts': "import { Hono } from 'hono';\nexport const app = new Hono();\napp.get('/items', (c) => c.json([]));\n" });
    expect((await rule(noAuth, 'missing-auth-route')).length).toBeGreaterThan(0);
  });
  it('an admin route that only touches admin-only RLS tables is a warning; with a public table it stays critical', async () => {
    const sql = (extra: string) =>
      'create table public.report_admin (id int primary key);\nalter table public.report_admin enable row level security;\n' +
      'create policy "a" on public.report_admin for select to authenticated using (public.is_admin());\n' + extra;
    const route = (table: string) => `export async function GET() {\n  const { data } = await supabase.from(${table}).select('*');\n  return Response.json(data);\n}\n`;
    const dir = project({
      'package.json': pkg,
      'supabase/migrations/001.sql': sql(''),
      'lib/tables.ts': 'export const T = { REPORT_ADMIN: "report_admin" };\n',
      'app/api/admin/reports/route.ts': route('T.REPORT_ADMIN'),
    });
    expect((await rule(dir, 'missing-auth-route')).map((f) => f.severity)).toEqual(['warning']);
    const open = project({
      'package.json': pkg,
      'supabase/migrations/001.sql': sql('create table public.jobs (id int primary key);\nalter table public.jobs enable row level security;\ncreate policy "p" on public.jobs for select using (true);\n'),
      'app/api/admin/jobs/route.ts': route("'jobs'"),
      'lib/session.ts': 'export async function sessionUser() { return getSession(); }\n',
    });
    expect((await rule(open, 'missing-auth-route')).map((f) => f.severity)).toEqual(['critical']);
  });
});
