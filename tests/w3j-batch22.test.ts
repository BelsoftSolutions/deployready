import { scanFiles, byRule } from './w2-helpers';
import { SeverityScorer } from '../src/analysis/SeverityScorer';
import { isLiveServiceRoleJwt } from '../src/secrets/verifiedShape';
import { replayMigrations } from '../src/analysis/postgres/model';
import { analyzeSupabaseObjects } from '../src/analysis/postgres/deep';
import { scanFirebaseRules } from '../src/firebase/rules';
import { isEnvTemplateName } from '../src/utils/fixtureNames';
import { makeFinding } from '../src/utils/finding';
import type { Finding } from '../src/types';

jest.setTimeout(60000);

const sevs = (f: Finding[], rule: string): string[] => byRule(f, rule).map((x) => x.severity);
const b64 = (o: object): string => Buffer.from(JSON.stringify(o)).toString('base64url');
// Signature segment: a long random-looking value built at run time (not a real signature).
const SIG = ['aB3dE5gH7jK9mN2pR4tV6xZ8cF1hJ3lN5pQ7sT9uV', 'wX2yZ4'].join('');
const jwt = (payload: object): string => ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', b64(payload), SIG].join('.');
const REAL = { iss: 'supabase', ref: 'qwzkxmnvbplrtyhgfdsa', role: 'service_role', iat: 1700000000, exp: 4102444800 };

describe('w3j item 1: a committed service_role JWT is critical wherever it sits', () => {
  it.each(['scripts/seed.mjs', 'scripts/db/reset.ts', 'tools/migrate.mjs', 'dev/setup.ts', 'db/seed.js', 'seed/run.ts', 'qa/audit.mjs', 'src/lib/admin.ts'])('critical in %s', async (file) => {
    const f = await scanFiles({ [file]: `const KEY = '${jwt(REAL)}';\nexport default KEY;\n` });
    expect(sevs(f, 'hardcoded-secret')).toEqual(['critical']);
  });
  it('stays critical in a test folder when the payload names a real project', async () => {
    const f = await scanFiles({ 'tests/helpers/admin.ts': `export const KEY = '${jwt(REAL)}';\n` });
    expect(sevs(f, 'hardcoded-secret')).toEqual(['critical']);
  });
  it.each([
    ['example project ref', { ...REAL, ref: 'example' }],
    ['localhost stack', { iss: 'supabase-demo', role: 'service_role', exp: 1983812996 }],
    ['test ref', { ...REAL, ref: 'test-project' }],
  ])('a stand-in (%s) in a test folder is not critical', async (_n, payload) => {
    const f = await scanFiles({ 'tests/helpers/admin.ts': `export const KEY = '${jwt(payload)}';\n` });
    expect(sevs(f, 'hardcoded-secret').filter((s) => s === 'critical')).toEqual([]);
  });
  it('isLiveServiceRoleJwt rejects stand-ins, unsigned and non service_role tokens', () => {
    expect(isLiveServiceRoleJwt(jwt(REAL))).toBe(true);
    expect(isLiveServiceRoleJwt(jwt({ ...REAL, role: 'anon' }))).toBe(false);
    expect(isLiveServiceRoleJwt(jwt({ ...REAL, ref: 'localhost' }))).toBe(false);
    expect(isLiveServiceRoleJwt(jwt({ ...REAL, exp: 1000 }))).toBe(false);
    expect(isLiveServiceRoleJwt(['eyJhbGciOiJIUzI1NiJ9', b64(REAL), ''].join('.'))).toBe(false);
  });
  it('other live-shaped provider keys: critical in scripts/, warning in seed and test code', async () => {
    const live = 'sk_' + 'live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2';
    expect(sevs(await scanFiles({ 'scripts/charge.mjs': `const k = '${live}';\n` }), 'hardcoded-secret')).toEqual(['critical']);
    expect(sevs(await scanFiles({ 'scripts/seed/charge.mjs': `const k = '${live}';\n` }), 'hardcoded-secret')).toEqual(['warning']);
    expect(sevs(await scanFiles({ 'tests/charge.test.ts': `const k = '${live}';\n` }), 'hardcoded-secret')).toEqual(['warning']);
  });
  it('a deliberate warning on a hardcoded secret survives SeverityScorer', () => {
    const f = makeFinding({ rule: 'hardcoded-secret', title: 't', severity: 'warning', category: 'security', source: 'static', file: 'a.js', line: 1, description: 'd', recommendation: 'r' });
    expect(SeverityScorer.apply([f])[0]!.severity).toBe('warning');
  });
});

describe('w3j item 2: hardcoded password constant compared with user input in client code', () => {
  const page = (body: string): Record<string, string> => ({ 'app/admin/page.tsx': `'use client';\nimport { useState } from 'react';\n${body}\n` });
  const pw = 'Zk39' + 'Qmx!27';
  it.each([
    ['plain constant', `const ADMIN_PASSWORD = '${pw}';\nexport default function P() { const [input, setInput] = useState(''); const go = () => { if (input === ADMIN_PASSWORD) setInput('ok'); }; return <b onClick={go} />; }`],
    ['property of a credentials object', `const ADMIN = { user: 'boss', password: '${pw}' };\nexport default function P() { const [input] = useState(''); const go = () => input === ADMIN.password; return <b onClick={go} />; }`],
    ['env fallback literal', `const ADMIN_PASSWORD = process.env.NEXT_PUBLIC_ADMIN_PW || '${pw}';\nexport default function P() { const [input] = useState(''); const go = () => input.trim() === ADMIN_PASSWORD; return <b onClick={go} />; }`],
    ['admin key constant', `const ADMIN_KEY = '${pw}';\nexport default function P() { const [code] = useState(''); const go = (e: any) => e.target.value == ADMIN_KEY; return <b onClick={go} />; }`],
    ['inline literal against a pw state', `export default function P() { const [pw] = useState(''); const go = () => pw === '${pw}'; return <b onClick={go} />; }`],
  ])('critical: %s', async (_n, body) => {
    const f = await scanFiles(page(body));
    expect(sevs(f, 'hardcoded-secret')).toEqual(['critical']);
    expect(JSON.stringify(f)).not.toContain(pw);
  });
  it.each([
    ['a route path constant', `const CHANGE_PASSWORD = '/auth/change-password';\nexport default function P() { const [x] = useState(''); return <a href={x === CHANGE_PASSWORD ? '/a' : CHANGE_PASSWORD} />; }`],
    ['a label', `const PASSWORD_LABEL = 'Enter your password here';\nexport default function P() { const [x] = useState(''); return <b>{x === PASSWORD_LABEL ? 1 : 2}</b>; }`],
    ['a placeholder value', `const ADMIN_PASSWORD = 'your-password-here';\nexport default function P() { const [x] = useState(''); return <b>{x === ADMIN_PASSWORD ? 1 : 2}</b>; }`],
    ['a constant never compared with input', `const ADMIN_PASSWORD = '${pw}';\nexport default function P() { const [x] = useState(''); return <b>{x}{ADMIN_PASSWORD.length}</b>; }`],
  ])('not a password gate: %s', async (_n, body) => {
    const f = await scanFiles(page(body));
    expect(sevs(f, 'hardcoded-secret')).toEqual([]);
  });
});

describe('w3j item 3: Firebase client writes without a committed rules file', () => {
  const client = "import { getFirestore, addDoc, collection } from 'firebase/firestore';\nconst db = getFirestore();\nexport const save = (x: object) => addDoc(collection(db, 'notes'), x);\n";
  it('warns when the browser writes and no rules file exists', async () => {
    const f = await scanFiles({ 'src/lib/db.ts': client, 'firebase.json': '{"hosting":{"public":"dist"}}' });
    expect(sevs(f, 'firebase-rules-not-committed')).toEqual(['warning']);
  });
  it('warns without firebase.json too', async () => {
    expect(sevs(await scanFiles({ 'src/lib/db.ts': client }), 'firebase-rules-not-committed')).toEqual(['warning']);
  });
  it('is quiet when a rules file is committed', async () => {
    const f = await scanFiles({ 'src/lib/db.ts': client, 'firestore.rules': "rules_version = '2';\nservice cloud.firestore { match /databases/{d}/documents { match /notes/{id} { allow read, write: if request.auth != null && request.auth.uid == id; } } }\n" });
    expect(sevs(f, 'firebase-rules-not-committed')).toEqual([]);
  });
  it('is quiet when firebase.json names a rules file', async () => {
    const f = await scanFiles({ 'src/lib/db.ts': client, 'firebase.json': '{"firestore":{"rules":"config/fs.txt"}}' });
    expect(sevs(f, 'firebase-rules-not-committed')).toEqual([]);
  });
  it('is quiet when the code only reads, or runs on the server with the Admin SDK', async () => {
    const read = "import { getFirestore, getDocs, collection } from 'firebase/firestore';\nexport const all = () => getDocs(collection(getFirestore(), 'notes'));\n";
    expect(sevs(await scanFiles({ 'src/lib/db.ts': read }), 'firebase-rules-not-committed')).toEqual([]);
    const admin = "import admin from 'firebase-admin';\nexport const save = (x: object) => admin.firestore().collection('notes').add(x);\n";
    expect(sevs(await scanFiles({ 'functions/index.ts': admin }), 'firebase-rules-not-committed')).toEqual([]);
  });
});

describe('w3j item 4: view-rls-bypass on safe columns', () => {
  const T = `create table public.profiles (id uuid primary key, email text, display_name text, avatar_url text);
alter table public.profiles enable row level security;
create policy "own" on public.profiles for select to authenticated using ((select auth.uid()) = id);
`;
  const run = (sql: string): string[] => analyzeSupabaseObjects(replayMigrations([{ relPath: 'supabase/migrations/001.sql', source: sql }]), { supabase: true }).filter((i) => i.rule === 'view-rls-bypass').map((i) => i.severity);
  it('a view of only public-looking columns is info', () => {
    expect(run(T + 'create view public.public_profiles as select display_name, avatar_url from public.profiles;')).toEqual(['info']);
    expect(run(T + 'create view public.creators as select display_name, avatar_url from public.profiles;')).toEqual(['info']);
  });
  it('a view that exposes email or select * stays critical', () => {
    expect(run(T + 'create view public.public_profiles as select display_name, email from public.profiles;')).toEqual(['critical']);
    expect(run(T + 'create view public.public_profiles as select * from public.profiles;')).toEqual(['critical']);
  });
});

describe('w3j item 5: edge-function-no-auth knows more caller checks', () => {
  const head = "import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';\n";
  const mk = "  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n";
  const fn = (name: string, src: string): Record<string, string> => ({ [`supabase/functions/${name}/index.ts`]: src });
  it('a hashed X-API-Key lookup is a caller check', async () => {
    const f = await scanFiles(fn('ingest', `${head}Deno.serve(async (req) => {\n${mk}  const apiKey = req.headers.get('X-API-Key');\n  if (!apiKey) return new Response('no', { status: 401 });\n  const keyHash = await sha(apiKey);\n  const { data: k } = await supabase.from('integration_keys').select('id, org_id').eq('key_hash', keyHash).maybeSingle();\n  if (!k) return new Response('invalid', { status: 401 });\n  const body = await req.json();\n  await supabase.from('events').insert({ org_id: k.org_id, body });\n  return new Response('ok');\n});\n`));
    expect(sevs(f, 'edge-function-no-auth')).toEqual([]);
  });
  it('a key header that is read but never looked up stays critical', async () => {
    const f = await scanFiles(fn('ingest', `${head}Deno.serve(async (req) => {\n${mk}  const apiKey = req.headers.get('X-API-Key');\n  const body = await req.json();\n  await supabase.from('events').insert({ key: apiKey, body });\n  return new Response('ok');\n});\n`));
    expect(sevs(f, 'edge-function-no-auth')).toEqual(['critical']);
  });
  it.each([
    ['Clerk verifyWebhook', "import { verifyWebhook } from 'npm:@clerk/backend/webhooks';\n", '  const evt = await verifyWebhook(req);\n'],
    ['Svix Webhook().verify', "import { Webhook } from 'https://esm.sh/svix@1.15.0';\n", "  const evt = new Webhook(Deno.env.get('HOOK_SECRET')!).verify(await req.text(), Object.fromEntries(req.headers));\n"],
    ['Stripe constructEventAsync', "import Stripe from 'https://esm.sh/stripe@14';\n", "  const evt = await new Stripe('x').webhooks.constructEventAsync(await req.text(), req.headers.get('stripe-signature')!, Deno.env.get('WH')!);\n"],
    ['Resend webhooks.verify', "import { Resend } from 'npm:resend';\n", "  const evt = new Resend('x').webhooks.verify({ payload: await req.text(), headers: {}, webhookSecret: Deno.env.get('WH')! });\n"],
  ])('%s is a signature check', async (_n, imp, verify) => {
    const f = await scanFiles(fn('hook', `${head}${imp}Deno.serve(async (req) => {\n${mk}${verify}  await supabase.from('log').insert({ evt });\n  return new Response('ok');\n});\n`));
    expect(sevs(f, 'edge-function-no-auth')).toEqual([]);
  });
  it('an admin-gated key preview is info, an ungated one stays critical', async () => {
    const gated = `${head}Deno.serve(async (req) => {\n${mk}  const token = (req.headers.get('Authorization') ?? '').replace('Bearer ', '');\n  const { data: { user } } = await supabase.auth.getUser(token);\n  if (!user) return new Response('no', { status: 401 });\n  const { data: role } = await supabase.from('user_roles').select('role').eq('user_id', user.id).eq('role', 'admin').maybeSingle();\n  if (!role) return new Response('no', { status: 403 });\n  const k = Deno.env.get('OPENAI_API_KEY') ?? '';\n  return new Response(JSON.stringify({ preview: k.slice(0, 4) }));\n});\n`;
    expect(sevs(await scanFiles(fn('keys', gated)), 'secret-prefix-leak')).toEqual(['info']);
    const open = `Deno.serve(() => { const k = Deno.env.get('OPENAI_API_KEY') ?? ''; return new Response(JSON.stringify({ preview: k.slice(0, 4) })); });\n`;
    expect(sevs(await scanFiles(fn('keys', open)), 'secret-prefix-leak')).toEqual(['critical']);
  });
});

describe('w3j item 6: hardcoded-secret false positives', () => {
  it('demo env files are templates', () => {
    for (const n of ['.env.demo', 'env.example', '.env.sample', '.env.example', 'config/.env.demo', 'example.env']) expect(isEnvTemplateName(n)).toBe(true);
    expect(isEnvTemplateName('.env.production')).toBe(false);
  });
  it('a demo env file is not reported as a committed env file', async () => {
    const f = await scanFiles({ '.env.demo': 'API_KEY=' + 'Zx9qLm2Vb7Nc4Tj8Wp5R\n' });
    expect(byRule(f, 'env-not-ignored')).toEqual([]);
  });
  it('a bearer / connection string in a comment that describes auth is not critical', async () => {
    const f = await scanFiles({ 'src/auth.ts': '// Authorization: Bearer ' + 'Zx9qLm2Vb7Nc4Tj8Wp5RfGh3Kd6Ps1Yt\nexport const x = 1;\n' });
    expect(sevs(f, 'hardcoded-secret').filter((s) => s === 'critical')).toEqual([]);
  });
  it('a route-path constant named like a password is not a secret', async () => {
    const f = await scanFiles({ 'src/components/AuthProvider.tsx': "const CHANGE_PASSWORD = '/auth/change-password';\nconst RESET_PASSWORD_PATH = 'reset-password';\nexport const R = [CHANGE_PASSWORD, RESET_PASSWORD_PATH];\n" });
    expect(byRule(f, 'hardcoded-secret')).toEqual([]);
    expect(byRule(f, 'possible-hardcoded-secret')).toEqual([]);
  });
});

describe('w3j item 7: firebase-rules-open on public storage assets', () => {
  const st = (body: string): string => `rules_version = '2';\nservice firebase.storage {\n  match /b/{bucket}/o {\n${body}\n  }\n}\n`;
  const sv = (src: string): string[] => scanFirebaseRules('storage.rules', src).filter((f) => f.rule === 'firebase-rules-open').map((f) => f.severity);
  it('public read on a recursive wildcard with gated writes is a warning', () => {
    expect(sv(st("    match /{allPaths=**} {\n      allow read: if true;\n      allow write: if request.auth != null && request.auth.token.admin == true;\n    }"))).toEqual(['warning']);
  });
  it('open writes stay critical', () => {
    expect(sv(st('    match /{allPaths=**} {\n      allow read, write: if true;\n    }'))).toEqual(['critical']);
  });
  it('public recursive read next to a per-user path stays critical', () => {
    expect(sv(st('    match /{allPaths=**} {\n      allow read: if true;\n    }\n    match /users/{userId}/{file=**} {\n      allow read, write: if request.auth.uid == userId;\n    }'))).toEqual(['critical']);
  });
  it('Firestore recursive public read stays critical', () => {
    const fs = "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{d}/documents {\n    match /{document=**} {\n      allow read: if true;\n    }\n  }\n}\n";
    expect(scanFirebaseRules('firestore.rules', fs).filter((f) => f.rule === 'firebase-rules-open').map((f) => f.severity)).toEqual(['critical']);
  });
});
