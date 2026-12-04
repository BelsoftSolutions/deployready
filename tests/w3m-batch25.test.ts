import { scanFiles, scanTrackedFiles, byRule } from './w2-helpers';
import { scanFirebaseFiles } from '../src/firebase/static';
import { classifyEnvSecrets, hasPemPrivateKey } from '../src/secrets/secretTypes';

jest.setTimeout(60000);

// An obviously fake PEM body, built at runtime (never a literal key).
const body = (n = 200): string => Buffer.from(Array.from({ length: n }, (_, i) => (i * 7 + 3) % 256)).toString('base64');
const pem = (nl: string, b = body()): string => `-----BEGIN ${'PRIVATE'} KEY-----${nl}${b}${nl}-----END PRIVATE KEY-----${nl}`;
const sev = (f: { severity: string }[]): string[] => f.map((x) => x.severity);

describe('w3m item 1: committed env files and key files with a private key', () => {
  it('detects escaped and real-newline PEM bodies, not stubs', () => {
    expect(hasPemPrivateKey(`K="${pem('\\n')}"`)).toBe(true);
    expect(hasPemPrivateKey(pem('\n'))).toBe(true);
    expect(hasPemPrivateKey('K="-----BEGIN PRIVATE KEY-----\\nabc\\n-----END PRIVATE KEY-----"')).toBe(false);
    expect(classifyEnvSecrets(`FIREBASE_CLIENT_EMAIL="a@b.example"\nFIREBASE_PRIVATE_KEY="${pem('\\n')}"\n`)).toContain('private_key');
  });
  it('a tracked .env with an escaped Firebase private key is proven critical', async () => {
    const f = await scanTrackedFiles({ '.env': `FIREBASE_PRIVATE_KEY="${pem('\\n')}"\nFIREBASE_CLIENT_EMAIL="svc@proj.example"\n`, 'package.json': '{}' });
    const e = byRule(f, 'env-not-ignored');
    expect(sev(e)).toEqual(['critical']);
    expect(e[0]!.proven).toBe(true);
    expect(JSON.stringify(e[0])).not.toContain(body().slice(0, 40));
  });
  it('.env.production with a multi-line PEM is critical too; placeholders stay a warning', async () => {
    const f = await scanTrackedFiles({ '.env.production': `PRIVATE_KEY="${pem('\n')}"\n`, 'package.json': '{}' });
    expect(sev(byRule(f, 'env-not-ignored'))).toEqual(['critical']);
    const g = await scanTrackedFiles({ '.env': 'FIREBASE_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\nplaceholder\\n-----END PRIVATE KEY-----\\n"\nAPP_NAME=demo\n', 'package.json': '{}' });
    expect(byRule(g, 'env-not-ignored').every((x) => !x.proven)).toBe(true);
  });
  it('a service-account JSON named like one is critical even without a type line', async () => {
    const json = JSON.stringify({ client_email: 'svc@proj.example', private_key: pem('\n'), project_id: 'p' });
    const f = scanFirebaseFiles([{ relPath: 'keys/my-firebase-adminsdk-x1.json', source: json }]).findings;
    expect(sev(byRule(f, 'firebase-service-account-committed'))).toEqual(['critical']);
    const stub = JSON.stringify({ client_email: 'svc@proj.example', private_key: '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n' });
    expect(scanFirebaseFiles([{ relPath: 'keys/my-firebase-adminsdk-x1.json', source: stub }]).findings).toEqual([]);
  });
});

describe('w3m item 2: client-supplied identity header', () => {
  const sources = (extra: Record<string, string> = {}): Record<string, string> => ({
    'package.json': '{"dependencies":{"next":"14","next-auth":"4"}}',
    'lib/auth.ts': 'import { getServerSession } from "next-auth"; export const s = () => getServerSession();',
    ...extra,
  });
  const routeRule = (f: Awaited<ReturnType<typeof scanFiles>>, p: string) => byRule(f, 'missing-auth-route').filter((x) => x.file === p);
  it('POST, GET, destructured and helper-read headers are all reported critical', async () => {
    const f = await scanFiles(
      sources({
        'app/api/reward/claim/route.ts': "export async function POST(req: Request) { const userId = req.headers.get('x-user-id'); await db.reward.update({ where: { userId }, data: { claimed: true } }); return Response.json({ ok: true }); }",
        'app/api/quest/progress/route.ts': "export async function GET(request: Request) { const userId = request.headers.get('X-User-Id'); const rows = await db.quest.findMany({ where: { userId } }); return Response.json(rows); }",
        'app/api/profile/route.ts': "export async function GET(req: Request) { const { 'x-uid': uid } = Object.fromEntries(req.headers); const p = await db.profile.findFirst({ where: { uid } }); return Response.json(p); }",
        'lib/identity.ts': "export function callerId(req: Request) { return req.headers.get('x-account-id'); }",
        'app/api/orders/route.ts': "import { callerId } from '@/lib/identity'; export async function GET(req: Request) { const id = callerId(req); const o = await db.order.findMany({ where: { accountId: id } }); return Response.json(o); }",
      }),
    );
    for (const p of ['app/api/reward/claim/route.ts', 'app/api/quest/progress/route.ts', 'app/api/profile/route.ts', 'app/api/orders/route.ts']) {
      const r = routeRule(f, p);
      expect(sev(r)).toEqual(['critical']);
      expect(r[0]!.proven).toBe(true);
    }
  });
  it('does not flag handlers that verify the caller, or a header set by trusted middleware', async () => {
    const guarded = await scanFiles(
      sources({ 'app/api/x/route.ts': "export async function POST(req: Request) { const s = await getServerSession(); const userId = req.headers.get('x-user-id'); await db.t.update({ where: { userId }, data: {} }); return Response.json({}); }" }),
    );
    expect(routeRule(guarded, 'app/api/x/route.ts').filter((x) => x.severity === 'critical')).toEqual([]);
    const mw = await scanFiles(
      sources({
        'middleware.ts': "export async function middleware(req) { const claims = await verify(req); const h = new Headers(req.headers); h.set('x-user-id', claims.sub); return NextResponse.next({ request: { headers: h } }); }",
        'app/api/y/route.ts': "export async function GET(req: Request) { const userId = req.headers.get('x-user-id'); const r = await db.t.findMany({ where: { userId } }); return Response.json(r); }",
      }),
    );
    expect(routeRule(mw, 'app/api/y/route.ts').filter((x) => x.severity === 'critical')).toEqual([]);
  });
});

describe('w3m item 3: false-positive warnings', () => {
  const base = { 'package.json': '{"dependencies":{"next":"14","next-auth":"4"}}', 'lib/auth.ts': 'import { getServerSession } from "next-auth"; export const s = () => getServerSession();' };
  it('local gate helpers called before data access are not a missing check', async () => {
    const f = await scanFiles({
      ...base,
      'app/api/trainer/invite/route.js': "async function trainerGate(req) { const t = req.headers.get('x-t'); return t ? { id: t } : null; }\nexport async function POST(req) { const g = await trainerGate(req); if (!g) return new Response('no', { status: 401 }); await db.invite.create({ data: { by: g.id } }); return Response.json({}); }",
      'app/api/proj/route.js': "export async function PATCH(req) { const p = await ownedProject(req); if (!p) return Response.json({}, { status: 404 }); await db.project.update({ where: { id: p.id }, data: {} }); return Response.json({}); }",
      'app/api/open/route.js': "export async function POST(req) { const b = await req.json(); await db.thing.create({ data: b }); return Response.json({}); }",
    });
    const sevOf = (p: string) => sev(byRule(f, 'missing-auth-route').filter((x) => x.file === p));
    expect(sevOf('app/api/trainer/invite/route.js').filter((s) => s !== 'info')).toEqual([]);
    expect(sevOf('app/api/proj/route.js').filter((s) => s !== 'info')).toEqual([]);
    expect(sevOf('app/api/open/route.js')).toEqual(['warning']);
  });
  it('an admin logout route is info', async () => {
    const f = await scanFiles({ ...base, 'app/api/admin/logout/route.ts': "export async function POST() { const r = Response.json({ ok: true }); r.headers.append('set-cookie', 'admin=; Max-Age=0'); return r; }" });
    expect(sev(byRule(f, 'missing-auth-route').filter((x) => (x.file ?? '').includes('logout')))).toEqual(['info']);
  });
  it('contract addresses and storage key names are not secrets; a real secret-named literal still is', async () => {
    const f = await scanFiles({
      'package.json': '{}',
      'lib/contracts.ts': `export const TOKEN_ADDRESS = '0x${'ab12'.repeat(10)}';\nexport const NFT_SECRET_ADDRESS = '0x${'cd34'.repeat(10)}';\n`,
      'src/Confirm.tsx': "const CONFIRM_TOKEN_KEY = 'parent_confirm_token';\nexport const g = () => localStorage.getItem(CONFIRM_TOKEN_KEY);\n",
      'src/real.ts': "export const API_SECRET = 'Zq8v" + "Lm2xKp9TrW4nBc7YdHf3';\n",
    });
    const hits = byRule(f, 'possible-hardcoded-secret').map((x) => x.file);
    expect(hits).not.toContain('lib/contracts.ts');
    expect(hits).not.toContain('src/Confirm.tsx');
    expect(hits).toContain('src/real.ts');
  });
  it('a Mapbox public env token is info', async () => {
    const f = await scanFiles({ 'package.json': '{}', 'src/Map.tsx': "'use client';\nmapboxgl.accessToken = process.env.NEXT_PUBLIC_MAPBOX_ACCESS_TOKEN;\nconst s = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;\n" });
    const n = byRule(f, 'next-public-secret');
    expect(n.find((x) => /Mapbox/.test(x.title))?.severity).toBe('info');
    expect(n.some((x) => x.severity !== 'info')).toBe(true);
  });
  it('reference / structure sql dumps are info for rls-not-enabled; a real migration is still reported', async () => {
    const sql = 'create table public.leaderboard (id uuid primary key, score int);\ngrant select on public.leaderboard to anon;\n';
    const dep = { 'package.json': '{"dependencies":{"@supabase/supabase-js":"2"}}', 'src/db.ts': "import { createClient } from '@supabase/supabase-js'; export const c = createClient('https://x.example', 'k');" };
    for (const name of ['db_structure_reference.sql', 'table_structure.sql', 'schema_dump_v2.sql', 'prod_snapshot.sql']) {
      const f = await scanFiles({ ...dep, [name]: sql });
      expect(sev(byRule(f, 'rls-not-enabled'))).toEqual(['info']);
    }
    const g = await scanFiles({ ...dep, 'supabase/migrations/001_init.sql': sql });
    expect(sev(byRule(g, 'rls-not-enabled')).every((x) => x !== 'info')).toBe(true);
    expect(byRule(g, 'rls-not-enabled').length).toBeGreaterThan(0);
  });
});
