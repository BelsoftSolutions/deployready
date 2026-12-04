import { scanFiles, byRule } from './w2-helpers';
import { edgeAuthVerdict, hasAuthLikeConstruct } from '../src/analysis/vuln/edgeAuth';
import { capRepeatedWarnings } from '../src/analysis/groupNotes';
import { secretHandout } from '../src/analysis/vuln/handoutGate';
import { seedAccountPassword } from '../src/analysis/vuln/seedPassword';
import type { Finding } from '../src/types';

const NEXT = { 'package.json': '{"dependencies":{"next":"14.0.0","next-auth":"4.0.0"}}', 'lib/session.ts': "import { getServerSession } from 'next-auth';\nexport const s = () => getServerSession();\n" };
const sevs = (f: Finding[], rule: string): string[] => byRule(f, rule).map((x) => x.severity);

describe('w3h item 1: imported gate helpers in route handlers and server actions', () => {
  const route = (imp: string, body: string): Record<string, string> => ({
    ...NEXT,
    'src/app/api/admin/work/tasks/route.ts': `${imp}\nexport async function POST(req: Request) {\n${body}\n  await db.task.create({ data: { title: String(b.title) } });\n  return Response.json({ ok: true });\n}\n`,
  });
  it('requireAdmin() imported from an alias path is at most info', async () => {
    const f = await scanFiles(route("import { requireAdmin } from '@/lib/admin-gate';", "  await requireAdmin(req);\n  const b = await req.json();"));
    expect(sevs(f, 'missing-auth-route')).not.toContain('warning');
    expect(sevs(f, 'missing-auth-route')).not.toContain('critical');
  });
  it.each([
    ['assertAdmin', "import { assertAdmin } from '../../../../../lib/guard';", '  await assertAdmin();'],
    ['checkAuth', "import { checkAuth } from '@/lib/x';", '  const who = await checkAuth(req);'],
    ['permissionsFor (name only)', "import { permissionsFor } from '@/lib/p';", '  await permissionsFor(req);'],
    ['namespace', "import * as gate from '@/lib/gate';", '  await gate.requireStaff(req);'],
    ['aliased', "import { something as adminCheck } from '@/lib/x';", '  await adminCheck();'],
  ])('%s call at the top is a caller check', async (_n, imp, call) => {
    const f = await scanFiles(route(imp, `${call}\n  const b = await req.json();`));
    expect(sevs(f, 'missing-auth-route').filter((s) => s !== 'info')).toEqual([]);
  });
  it('a handler wrapper imported from a lib covers the handler', async () => {
    const f = await scanFiles({
      ...NEXT,
      'src/app/api/admin/work/keys/route.ts': "import { withAdmin } from '@/lib/with-admin';\nexport const POST = withAdmin(async (req: Request) => {\n  const b = await req.json();\n  await db.key.create({ data: b });\n  return Response.json({ ok: true });\n});\n",
    });
    expect(sevs(f, 'missing-auth-route').filter((s) => s !== 'info')).toEqual([]);
  });
  it('still warns: no gate at all, and an imported data helper that merely contains "user"', async () => {
    const none = await scanFiles(route("import { db2 } from '@/lib/db';", '  const b = await req.json();'));
    expect(sevs(none, 'missing-auth-route')).toContain('warning');
    const data = await scanFiles(route("import { deleteUser } from '@/lib/users';", '  const b = await req.json();\n  await deleteUser(b.id);'));
    expect(sevs(data, 'missing-auth-route')).toContain('warning');
  });
  it('still warns: the gate is called only after the data operation', async () => {
    const f = await scanFiles({
      ...NEXT,
      'src/app/api/admin/work/late/route.ts': "import { permissionsFor } from '@/lib/members';\nexport async function POST(req: Request) {\n  const b = await req.json();\n  await db.task.create({ data: b });\n  await permissionsFor(req);\n  return Response.json({ ok: true });\n}\n",
    });
    expect(sevs(f, 'missing-auth-route')).toContain('warning');
  });
  it('server action calling an imported requireAccess() is not reported; one without a gate still is', async () => {
    const ok = await scanFiles({
      ...NEXT,
      'src/app/g/actions.ts': "'use server';\nimport { requireAccess } from '@/lib/access';\nimport { db } from '@/lib/db';\nexport async function renameGroup(id: string, name: string) {\n  await requireAccess(id, 'admin');\n  await db.group.update({ where: { id }, data: { name } });\n}\n",
    });
    expect(byRule(ok, 'server-action-no-auth')).toHaveLength(0);
    const bad = await scanFiles({
      ...NEXT,
      'src/app/g/actions.ts': "'use server';\nimport { db } from '@/lib/db';\nexport async function renameGroup(id: string, name: string) {\n  await db.group.update({ where: { id }, data: { name } });\n}\n",
    });
    expect(byRule(bad, 'server-action-no-auth')).toHaveLength(1);
  });
});

describe('w3h item 2: warning concentration', () => {
  const mk = (i: number, over: Partial<Finding> = {}): Finding => ({
    id: `m${i}`, rule: 'missing-auth-route', title: 'Route has no sign-in check', severity: 'warning', category: 'security', source: 'static', description: 'd', recommendation: 'r', file: `app/api/r${i}/route.ts`, line: 3, ...over,
  });
  it('keeps the five best-evidenced of more than eight and groups the rest into one info note', () => {
    const fs: Finding[] = Array.from({ length: 12 }, (_, i) => mk(i, i === 9 ? { evidence: 'db.x.delete()', proven: true } : {}));
    capRepeatedWarnings(fs);
    const warnings = fs.filter((f) => f.severity === 'warning');
    expect(warnings).toHaveLength(5);
    expect(warnings.some((f) => f.id === 'm9')).toBe(true);
    const notes = fs.filter((f) => f.note);
    expect(notes).toHaveLength(1);
    expect(notes[0]!.severity).toBe('info');
    expect(notes[0]!.title).toMatch(/^7 more "missing-auth-route" warnings/);
  });
  it('leaves exactly eight alone, other rules, secrets and non-static findings', () => {
    const eight = Array.from({ length: 8 }, (_, i) => mk(i));
    capRepeatedWarnings(eight);
    expect(eight).toHaveLength(8);
    const secrets = Array.from({ length: 12 }, (_, i) => mk(i, { rule: 'possible-hardcoded-secret' }));
    capRepeatedWarnings(secrets);
    expect(secrets).toHaveLength(12);
    const engine = Array.from({ length: 12 }, (_, i) => mk(i, { source: 'engine:semgrep' as Finding['source'] }));
    capRepeatedWarnings(engine);
    expect(engine).toHaveLength(12);
    const mixed = [...Array.from({ length: 6 }, (_, i) => mk(i)), ...Array.from({ length: 6 }, (_, i) => mk(i + 20, { rule: 'ssrf' }))];
    capRepeatedWarnings(mixed);
    expect(mixed).toHaveLength(12);
  });
  it('does not touch criticals', () => {
    const fs = Array.from({ length: 12 }, (_, i) => mk(i, { severity: 'critical' }));
    capRepeatedWarnings(fs);
    expect(fs).toHaveLength(12);
  });
});

describe('w3h item 3: hardcoded-secret in test / fixture / mock / seed / demo files', () => {
  const live = 'sk_' + 'live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2';
  const flat = 'sk_' + 'live_' + 'x'.repeat(24);
  it.each([
    'tests/billing.test.ts', 'src/__tests__/pay.ts', 'fixtures/keys.ts', 'src/mocks/stripe.ts', 'db/seed/accounts.ts', 'seed-data.ts', 'demo/app.ts', 'examples/pay.ts', 'src/pay.spec.ts',
  ])('live-shaped key in %s is a warning, never critical', async (file) => {
    const f = await scanFiles({ [file]: `export const K = "${live}";\n` });
    expect(sevs(f, 'hardcoded-secret')).toEqual(['warning']);
  });
  it('a low-variety value in a test file is info', async () => {
    const f = await scanFiles({ 'tests/billing.test.ts': `export const K = "${flat}";\n` });
    expect(sevs(f, 'hardcoded-secret').filter((s) => s !== 'info')).toEqual([]);
  });
  it('the same live-shaped key in app code stays critical', async () => {
    const f = await scanFiles({ 'src/pay.ts': `export const K = "${live}";\n` });
    expect(sevs(f, 'hardcoded-secret')).toContain('critical');
  });
});

describe('w3h item 4: sql-injection in tooling folders', () => {
  const code = "import { Client } from 'pg';\nexport async function run(c: Client, id: string) {\n  return c.query(`select * from items where id = '${id}'`);\n}\n";
  it.each(['perf/interactions/site.ts', 'benchmarks/q.ts', 'db/migrations/run.ts', 'recordings/flows/a.mjs', 'scripts/q.ts'])('%s is info', async (file) => {
    const f = await scanFiles({ 'package.json': '{"dependencies":{"pg":"8.0.0"}}', [file]: code });
    expect(sevs(f, 'sql-injection').filter((s) => s !== 'info')).toEqual([]);
  });
  it('application code with the same pattern still warns or worse', async () => {
    const f = await scanFiles({
      'package.json': '{"dependencies":{"pg":"8.0.0","express":"4.0.0"}}',
      'src/server.ts': "import express from 'express';\nimport { Client } from 'pg';\nconst app = express();\nconst c = new Client();\napp.get('/i', async (req, res) => {\n  const r = await c.query(`select * from items where id = '${req.query.id}'`);\n  res.json(r.rows);\n});\n",
    });
    expect(byRule(f, 'sql-injection').length).toBeGreaterThan(0);
    expect(sevs(f, 'sql-injection')).not.toContain('info');
  });
});

describe('w3h item 5: imported session / device helpers count as a caller check', () => {
  const SVC = "const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n";
  const fn = (imp: string, call: string): string => `${imp}\n${SVC}Deno.serve(async (req) => { ${call}\n const b = await req.json(); await admin.from('t').insert(b); return new Response('ok'); });`;
  it.each([
    ["import { readDevice } from '../_shared/device.ts';", 'const d = await readDevice(req);'],
    ["import { memberFor } from '../_shared/members.ts';", 'const m = await memberFor(req);'],
    ["import { resolveTenant } from '../_shared/t.ts';", 'const t = await resolveTenant(req);'],
    ["import { staffFromToken } from '../_shared/s.ts';", 'const t = await staffFromToken(req);'],
  ])('%s is an auth-like construct (critical becomes warning)', (imp, call) => {
    const src = fn(imp, call);
    expect(hasAuthLikeConstruct(src)).toBe(true);
    expect(edgeAuthVerdict('record-visit', src)?.severity).toBe('warning');
  });
  it('without such a helper the same function is still critical', () => {
    expect(edgeAuthVerdict('record-visit', fn('', ''))?.severity).toBe('critical');
    expect(hasAuthLikeConstruct(fn("import { formatDate } from '../_shared/date.ts';", 'const d = formatDate(new Date());'))).toBe(false);
  });
});

describe('w3h miss 6a: edge function hands out DB URL / service key / env', () => {
  const body = (inner: string, pre = ''): string => `${pre}Deno.serve(async (req) => {\n${inner}\n});\n`;
  const P = 'supabase/functions/migrate-helper/index.ts';
  it('returns the DB URL and the service-role key to anyone', () => {
    const f = secretHandout(P, body("  const dbUrl = Deno.env.get('SUPABASE_DB_URL')!;\n  const key = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;\n  return new Response(JSON.stringify({ dbUrl, key }));"));
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
  });
  it('a DATABASE_URL in the response is a handout; the value is never printed', () => {
    const f = secretHandout(P, body("  return Response.json({ url: Deno.env.get('DATABASE_URL') });"));
    expect(f).toHaveLength(1);
    expect(JSON.stringify(f[0])).not.toMatch(/postgres:\/\//);
  });
  it('a static access key written in the source is not a gate', () => {
    const src = body("  const k = req.headers.get('x-access-key');\n  if (k !== ACCESS_KEY) return new Response('no', { status: 401 });\n  return Response.json({ url: Deno.env.get('SUPABASE_DB_URL'), key: Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') });", "const ACCESS_KEY = 'static-access-key-0123456789';\n");
    const f = secretHandout(P, src);
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
    expect(f[0]!.description).toMatch(/static access key/);
  });
  it('the whole environment in a response is a handout', () => {
    expect(secretHandout(P, body("  return Response.json(Deno.env.toObject());"))).toHaveLength(1);
  });
  it('safe: key compared with an env secret, an admin role check, a boolean', () => {
    expect(secretHandout(P, body("  if (req.headers.get('x-access-key') !== Deno.env.get('MIGRATE_ACCESS_KEY')) return new Response('no', { status: 401 });\n  return Response.json({ url: Deno.env.get('SUPABASE_DB_URL') });"))).toHaveLength(0);
    expect(secretHandout(P, body("  return Response.json({ configured: Boolean(Deno.env.get('SUPABASE_DB_URL')) });"))).toHaveLength(0);
    expect(secretHandout(P, body("  const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!);\n  return Response.json({ url: Deno.env.get('SUPABASE_URL'), anon: Deno.env.get('SUPABASE_ANON_KEY') });"))).toHaveLength(0);
  });
});

describe('w3h miss 6b: admin-style edge function with the service role and no caller check', () => {
  const SVC = "const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n";
  // forwards to another function, no direct DB write: used to be a warning
  const src = SVC + "Deno.serve(async (req) => { const b = await req.json(); const r = await fetch(`${Deno.env.get('SUPABASE_URL')}/functions/v1/analyze`, { headers: { apikey: Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')! } }); return new Response(await r.text()); });";
  it.each(['admin-replay-feedback', 'coaching-admin', 'replay-events', 'backfill-scores', 'seed-data', 'migrate-legacy', 'reset-demo'])('%s is critical', (name) => {
    expect(edgeAuthVerdict(name, src)).toMatchObject({ severity: 'critical', reason: 'admin-action' });
  });
  it('an ordinary name keeps its warning, a password reset flow is not an admin tool, a caller check clears it', () => {
    expect(edgeAuthVerdict('get-report', src)?.severity).toBe('warning');
    expect(edgeAuthVerdict('password-reset', src)?.reason).not.toBe('admin-action');
    expect(edgeAuthVerdict('admin-replay', src.replace('const b =', 'await admin.auth.getUser(req.headers.get("authorization")); const b ='))).toBeNull();
  });
  it('end to end with config.toml verify_jwt = false', async () => {
    const f = await scanFiles({
      'supabase/config.toml': '[functions.admin-replay-feedback]\nverify_jwt = false\n',
      'supabase/functions/admin-replay-feedback/index.ts': src,
    });
    expect(sevs(f, 'edge-function-no-auth')).toContain('critical');
  });
});

describe('w3h miss 6c: seed / demo accounts with hardcoded admin passwords', () => {
  const pw = 'Demo-Admin-' + '2024!';
  const seed = (extra = ''): string => `Deno.serve(async () => {\n  const accounts = [{ email: 'admin@shop.example', password: '${pw}', role: 'admin' }, { email: 'c@shop.example', password: 'Cust-${'2024'}!x', role: 'customer' }];\n  for (const a of accounts) await admin.auth.admin.createUser({ email: a.email, password: a.password, email_confirm: true });\n  ${extra}\n  return new Response('ok');\n});\n`;
  it('an edge function reachable over HTTP is critical, even behind a seed secret', () => {
    const f = seedAccountPassword('supabase/functions/seed-demo-accounts/index.ts', seed("if (req.headers.get('x-seed') !== Deno.env.get('SEED_SECRET')) return new Response('no');"));
    expect(f).toHaveLength(1);
    expect(f[0]!.rule).toBe('seed-account-password');
    expect(f[0]!.severity).toBe('critical');
    expect(JSON.stringify(f[0])).not.toContain(pw);
  });
  it('a seed script is a warning', () => {
    const f = seedAccountPassword('scripts/seed-admin.ts', "const ADMIN_PASSWORD = 'Admin-Pass-" + "2024';\nawait sb.auth.admin.createUser({ email: 'admin@x.example', password: ADMIN_PASSWORD });\n");
    expect(f.map((x) => x.severity)).toEqual(['warning']);
  });
  it('safe: generated or env passwords, placeholder, non-seed file', () => {
    expect(seedAccountPassword('scripts/seed-admin.ts', "const password = crypto.randomUUID();\nawait sb.auth.admin.createUser({ email: 'admin@x.example', password });\n")).toHaveLength(0);
    expect(seedAccountPassword('scripts/seed-admin.ts', "await sb.auth.admin.createUser({ email: 'admin@x.example', password: process.env.ADMIN_PASSWORD });\n")).toHaveLength(0);
    expect(seedAccountPassword('scripts/seed-admin.ts', "await sb.auth.admin.createUser({ email: 'admin@x.example', password: 'changeme' });\n")).toHaveLength(0);
    expect(seedAccountPassword('src/signup.ts', "await sb.auth.admin.createUser({ email: 'admin@x.example', password: 'Some-Password-1' });\n")).toHaveLength(0);
  });
  it('end to end: critical in a function, rule is not softened by the seed path', async () => {
    const f = await scanFiles({ 'supabase/functions/seed-demo-accounts/index.ts': seed() });
    expect(sevs(f, 'seed-account-password')).toEqual(['critical']);
  });
});

describe('w3h miss 6d: people table with PII readable by anon', () => {
  const sql = (cols: string, table = 'profiles', policy = 'Profiles are viewable by everyone'): Record<string, string> => ({
    'supabase/config.toml': 'project_id = "x"\n',
    'supabase/migrations/001.sql': `create table public.${table} (id uuid primary key references auth.users(id), ${cols});\nalter table public.${table} enable row level security;\ncreate policy "${policy}" on public.${table} for select using (true);\n`,
  });
  it.each(['email text', 'phone text', 'address text', 'dob date', 'ssn text'])('profiles with %s is critical', async (col) => {
    const f = await scanFiles(sql(`${col}, display_name text`));
    expect(sevs(f, 'rls-permissive-policy')).toEqual(['critical']);
  });
  it('profiles without PII columns stays a warning at most', async () => {
    const f = await scanFiles(sql('display_name text, avatar_url text'));
    expect(sevs(f, 'rls-permissive-policy')).not.toContain('critical');
  });
  it('a catalogue table with a contact email is not a people table', async () => {
    const f = await scanFiles(sql('title text, support_email text', 'categories', 'Categories are public'));
    expect(sevs(f, 'rls-permissive-policy')).not.toContain('critical');
  });
  it('signed-in-only read of profiles with email is not escalated by this rule', async () => {
    const files = sql('email text, display_name text');
    files['supabase/migrations/001.sql'] = files['supabase/migrations/001.sql']!.replace('using (true)', 'to authenticated using (true)');
    const f = await scanFiles(files);
    expect(sevs(f, 'rls-permissive-policy')).not.toContain('critical');
  });
});
