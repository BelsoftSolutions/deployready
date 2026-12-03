import { scanFirebaseRules } from '../src/firebase/rules';
import { isCriticalAllowed, setCriticalTierEnabled, tierFinding } from '../src/analysis/criticalTier';
import { edgeFunctionNoAuth } from '../src/analysis/vuln/edgeFn';
import { corsJs } from '../src/analysis/web/cors';
import { ssrfJs } from '../src/analysis/web/ssrf';
import { looksLikeRealSecret } from '../src/secrets/precision';
import { scanLine } from '../src/secrets/scan';
import { scanFiles, byRule } from './w2-helpers';

const fsRules = (body: string): string => `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n${body}\n  }\n}\n`;
const sev = (body: string): string[] => scanFirebaseRules('firestore.rules', fsRules(body)).filter((f) => f.rule === 'firebase-rules-open').map((f) => f.severity);

describe('w3d 1: firestore rules open on data collections are a proof-based critical', () => {
  it('firebase-rules-open is registered as allowed (proof) in the critical tier', () => {
    expect(isCriticalAllowed('firebase-rules-open')).toBe(true);
    const f = scanFirebaseRules('firestore.rules', fsRules('    match /customers/{id} {\n      allow read, write: if true;\n    }'))[0]!;
    setCriticalTierEnabled(true);
    try {
      expect(tierFinding(f).severity).toBe('critical');
    } finally {
      setCriticalTierEnabled(false);
    }
  });
  it('read+write / create / update / delete if true on customer, transaction and user collections is critical', () => {
    expect(sev('    match /customers/{id} {\n      allow read, write: if true;\n    }')).toEqual(['critical']);
    expect(sev('    match /transactions/{id} {\n      allow create, update, delete: if true;\n    }')).toEqual(['critical']);
    expect(sev('    match /users/{uid} {\n      allow read, write: if true;\n    }')).toEqual(['critical']);
  });
  it('a recursive open wildcard is critical', () => {
    expect(sev('    match /{document=**} {\n      allow read, write: if true;\n    }')).toEqual(['critical']);
  });
  it('if true write on a clearly public content collection stays a warning', () => {
    expect(sev('    match /products/{id} {\n      allow read, write: if true;\n    }')).toEqual(['warning']);
    expect(sev('    match /config/{id} {\n      allow write: if true;\n    }')).toEqual(['warning']);
  });
  it('a public read-only collection is not flagged as a write hole', () => {
    expect(sev('    match /posts/{id} {\n      allow read: if true;\n      allow write: if request.auth != null;\n    }')).toEqual([]);
  });
});

const head = `import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';\nimport { requireStaff, isInternalCaller } from '../_shared/auth.ts';\nconst admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n`;
const edge = (name: string, body: string, imports = head): string[] =>
  edgeFunctionNoAuth(`supabase/functions/${name}/index.ts`, `${imports}Deno.serve(async (req) => { ${body} });`).map((f) => f.severity);
const WRITE = `await admin.from('bookings').insert({ a: 1 }); return new Response('ok');`;

describe('w3d 2: imported auth helpers count as a caller check', () => {
  it('isInternalCaller / requireStaff imported from _shared and called: no finding', () => {
    expect(edge('send-confirm', `if (!(await isInternalCaller(req))) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual([]);
    expect(edge('send-confirm2', `const staff = await requireStaff(req); ${WRITE}`)).toEqual([]);
  });
  it('an imported guard that is never called is not a check', () => {
    expect(edge('send-confirm3', WRITE)).toEqual(['critical']);
  });
  it('an imported rate-limit helper is not a caller check', () => {
    const imports = head.replace('{ requireStaff, isInternalCaller }', '{ assertRateLimit }');
    expect(edge('send-confirm4', `await assertRateLimit('x'); ${WRITE}`, imports)).not.toEqual([]);
  });
  it('a guard-named function that is not imported from a local module is not trusted blindly', () => {
    const imports = head.replace(/import \{ requireStaff[^\n]*\n/, '');
    expect(edge('send-confirm5', `if (!(await isInternalCaller(req))) return new Response('no'); ${WRITE}`, imports)).toEqual(['critical']);
  });
});

const NEXT_PKG = JSON.stringify({ dependencies: { next: '14.0.0', 'next-auth': '4.0.0' } });
const adminPage = 'export default function Page() { return <div>admin</div>; }\n';
describe('w3d 2: middleware path protection for missing-auth-route', () => {
  const mw = (body: string): string => `import { NextResponse } from 'next/server';\nimport { getToken } from 'next-auth/jwt';\nexport async function middleware(req) {\n${body}\n}\nexport const config = { matcher: ['/admin/:path*'] };\n`;
  const run = async (middleware: string, pageFile = 'src/app/admin/orders/page.tsx') =>
    byRule(await scanFiles({ 'package.json': NEXT_PKG, 'src/middleware.ts': middleware, [pageFile]: adminPage }), 'missing-auth-route');
  it('a protected-paths array checked against pathname with a token + redirect protects /admin pages', async () => {
    const hits = await run(mw("const protectedRoutes = ['/admin', '/account'];\nconst token = await getToken({ req });\nif (protectedRoutes.some((p) => req.nextUrl.pathname.startsWith(p)) && !token) return NextResponse.redirect(new URL('/login', req.url));\nreturn NextResponse.next();"));
    expect(hits).toEqual([]);
  });
  it('a regex test on pathname with a session cookie check protects route-group pages', async () => {
    const hits = await run(mw("const session = req.cookies.get('session-token');\nif (/^\\/admin/.test(req.nextUrl.pathname) && !session) return NextResponse.redirect(new URL('/login', req.url));\nreturn NextResponse.next();"), 'src/app/(dashboard)/admin/users/page.tsx');
    expect(hits).toEqual([]);
  });
  it('a middleware that checks nothing about identity does not protect /admin', async () => {
    const hits = await run("import { NextResponse } from 'next/server';\nexport function middleware(req) {\n  const protectedRoutes = ['/admin'];\n  if (req.nextUrl.pathname.startsWith('/maintenance')) return NextResponse.rewrite(new URL('/m', req.url));\n  return NextResponse.next();\n}\n");
    expect(hits.length).toBeGreaterThan(0);
  });
});

describe('w3d 3: non-Supabase schemas and identifier-like secret values', () => {
  const schema = 'create table public.customers (id serial primary key, email text);\ncreate table public.notes (id serial primary key, body text);\nalter table public.notes enable row level security;\n';
  it('rls-not-enabled on a plain Postgres schema (no supabase dir, no auth.uid, no anon role) is info', async () => {
    const f = byRule(await scanFiles({ 'package.json': JSON.stringify({ dependencies: { '@netlify/neon': '1.0.0' } }), 'db/schema.sql': schema }), 'rls-not-enabled');
    for (const x of f) expect(x.severity).toBe('info');
  });
  it('rls-not-enabled on a Supabase schema still fires', async () => {
    const supa = `${schema}create policy p on public.notes for select to authenticated using (auth.uid() = id);\n`;
    const f = byRule(await scanFiles({ 'supabase/migrations/001.sql': supa }), 'rls-not-enabled');
    expect(f.length).toBeGreaterThan(0);
    expect(f.some((x) => x.severity !== 'info')).toBe(true);
  });
  const real = (key: string, value: string): boolean => scanLine(`${key} = "${value}"`).some((s) => looksLikeRealSecret(s));
  it('npm script names, file names, env var names and kebab identifiers are not secrets', () => {
    expect(real('SECRET_SCRIPT', 'setup-secret')).toBe(false);
    expect(real('TOKEN_FILE', 'secrets.json')).toBe(false);
    expect(real('API_KEY_NAME', 'SUPABASE_SERVICE_ROLE_KEY')).toBe(false);
    expect(real('password_field', 'reset-password-token')).toBe(false);
    expect(real('SECRET_CMD', 'npm run setup:secrets')).toBe(false);
  });
  it('a random-looking secret value is still flagged', () => {
    expect(real('API_SECRET', 'q8Zr2LkP9xV4mT7nB3cW5yH1')).toBe(true);
  });
  it('a literal in a test-prefixed script file is not reported', async () => {
    const f = byRule(await scanFiles({ 'backend/test-register.js': "const password = 'q8Zr2LkP9xV4mT7nB3cW5yH1';\nmodule.exports = { password };\n" }), 'possible-hardcoded-secret');
    for (const x of f) expect(x.severity).toBe('info');
  });
});

describe('w3d 4: deliberately broken before/audit/demo schemas are info', () => {
  const bad = 'create table public.patients (id uuid primary key, name text);\nalter table public.patients enable row level security;\ncreate policy "all" on public.patients for all to anon using (true) with check (true);\n';
  it('audit/before-schema.sql findings are info, the same schema as a real migration is not', async () => {
    const audit = byRule(await scanFiles({ 'audit/before-schema.sql': bad }), 'rls-permissive-policy');
    expect(audit.length).toBeGreaterThan(0);
    for (const x of audit) expect(x.severity).toBe('info');
    const real = byRule(await scanFiles({ 'supabase/migrations/001_patients.sql': bad }), 'rls-permissive-policy');
    expect(real.some((x) => x.severity !== 'info')).toBe(true);
  });
  it('docs/ and examples/ schemas are info too', async () => {
    for (const file of ['docs/schema.sql', 'examples/vulnerable/schema.sql', 'db/before.sql', 'broken/schema.sql']) {
      const f = byRule(await scanFiles({ [file]: bad }), 'rls-permissive-policy');
      expect(f.length).toBeGreaterThan(0);
      for (const x of f) expect(x.severity).toBe('info');
    }
  });
});

describe('w3d 5: warning-precision classes', () => {
  it('cors: an inline allowlist ternary or an ALLOWED_ORIGINS.includes() boolean is a guard', () => {
    const inline = "import { isAllowedOrigin } from '../_shared/cors.ts';\nDeno.serve((req) => { const origin = req.headers.get('origin') ?? '';\n const headers = { 'Access-Control-Allow-Origin': isAllowedOrigin(origin) ? origin : 'https://app.example.com', 'Access-Control-Allow-Credentials': 'true' };\n return new Response('x', { headers }); });";
    const bool = "const ALLOWED = ['https://a.example.com'];\nfunction cors(req) { const origin = req.headers.get('origin'); const ok = ALLOWED.includes(origin); return { 'Access-Control-Allow-Origin': ok ? origin : ALLOWED[0] }; }";
    expect(corsJs('supabase/functions/x/index.ts', inline)).toEqual([]);
    expect(corsJs('supabase/functions/y/index.ts', bool)).toEqual([]);
  });
  it('cors: a plain reflection is still flagged', () => {
    const bad = "Deno.serve((req) => { const origin = req.headers.get('origin') ?? '';\n return new Response('x', { headers: { 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true' } }); });";
    expect(corsJs('supabase/functions/z/index.ts', bad).length).toBe(1);
  });
  it('xss-sink: a minified bundle is info; unescaped app code is not; an esc*() helper is skipped', async () => {
    const min = `!function(){${'var a=document.getElementById("x");'.repeat(80)}a.innerHTML=window.location.hash}();`;
    const f = await scanFiles({
      'assets/vendor-3f9a.min.js': min,
      'src/app.js': 'function show(el, v) { el.innerHTML = v.html; }\n',
      'src/ok.js': 'function show(el, v) { el.innerHTML = escapeAttr(v.name); }\n',
    });
    const x = byRule(f, 'xss-sink');
    expect(x.filter((h) => (h.file ?? '').startsWith('assets/')).every((h) => h.severity === 'info')).toBe(true);
    expect(x.filter((h) => h.file === 'src/app.js').length).toBe(1);
    expect(x.filter((h) => h.file === 'src/ok.js')).toEqual([]);
  });
  const defn = (body: string, grant = 'grant execute on function public.do_it(uuid) to authenticated;'): string =>
    `create table public.patients (id uuid primary key, user_id uuid, name text);\nalter table public.patients enable row level security;\ncreate policy p on public.patients for select to authenticated using (auth.uid() = user_id);\ncreate or replace function public.do_it(pid uuid) returns setof public.patients language plpgsql security definer set search_path = public as $$\nbegin\n${body}\n  return query select * from public.patients where id = pid;\nend;\n$$;\n${grant}\n`;
  it('definer: a guard helper called with perform / *_guard() / e_staff() counts as a caller check', async () => {
    for (const guard of ['  perform require_doctor();', '  perform admin_guard();', '  if not e_staff() then raise exception \'no\'; end if;']) {
      const f = byRule(await scanFiles({ 'supabase/migrations/001.sql': defn(guard) }), 'security-definer-rls-bypass');
      expect(f).toEqual([]);
    }
  });
  it('definer: with no guard the finding stays', async () => {
    const f = byRule(await scanFiles({ 'supabase/migrations/001.sql': defn('  -- nothing') }), 'security-definer-rls-bypass');
    expect(f.length).toBe(1);
  });
  it('sql-injection in a docs research script is info', async () => {
    const f = byRule(
      await scanFiles({ 'docs/research/probe.mjs': "import pg from 'pg';\nexport async function q(client, req) { return client.query(`select * from t where id = ${req.query.id}`); }\n" }),
      'sql-injection',
    );
    for (const x of f) expect(x.severity).toBe('info');
  });
});

describe('w3d 6: SSRF through a headless browser', () => {
  const route = (body: string): string => `export async function POST(req: Request) { const { url } = await req.json(); ${body} }`;
  it('page.goto(request url) and fetch(request url) are flagged', () => {
    expect(ssrfJs('app/api/shot/route.ts', route('const page = await browser.newPage(); await page.goto(url); return Response.json({ ok: 1 });')).length).toBe(1);
    expect(ssrfJs('app/api/proxy/route.ts', route('const r = await fetch(url); return new Response(await r.text());')).length).toBe(1);
  });
  it('a host allowlist before the call, or a fixed origin, is safe', () => {
    expect(ssrfJs('app/api/shot/route.ts', route("const u = new URL(url); if (!['example.com'].includes(u.hostname)) return new Response('no', { status: 400 }); const page = await browser.newPage(); await page.goto(url); return Response.json({ ok: 1 });"))).toEqual([]);
    expect(ssrfJs('app/api/x/route.ts', route('const page = await browser.newPage(); await page.goto(`https://example.com/p/${encodeURIComponent(url)}`); return Response.json({ ok: 1 });'))).toEqual([]);
  });
});
