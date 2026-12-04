import { scanFiles, byRule } from './w2-helpers';
import { analyzeRls } from '../src/analysis/rls';
import type { Finding } from '../src/types';

jest.setTimeout(60000);

const sevs = (f: Finding[], rule: string): string[] => byRule(f, rule).map((x) => x.severity);
const HEAD = "import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';\n";
const ADMIN = "const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n";
const fn = (name: string, body: string): Record<string, string> => ({ [`supabase/functions/${name}/index.ts`]: `${HEAD}Deno.serve(async (req) => {\n  ${ADMIN}${body}\n});\n` });

describe('w3k item 1: privilege-granting admin write from request input, no caller check', () => {
  it.each([
    ['updateUserById app_metadata role', 'manage-user', "const { userId, role } = await req.json();\n  await admin.auth.admin.updateUserById(userId, { app_metadata: { role } });\n  return new Response('ok');"],
    ['createUser with role from body (sign-up named)', 'signup', "const { email, password, role } = await req.json();\n  const { data } = await admin.auth.admin.createUser({ email, password, app_metadata: { role } });\n  return Response.json({ id: data.user?.id });"],
    ['inviteUserByEmail with is_admin', 'invite-user', "const body = await req.json();\n  await admin.auth.admin.inviteUserByEmail(body.email, { data: { is_admin: body.is_admin } });\n  return new Response('sent');"],
    ['insert into user_roles', 'set-role', "const { user_id, role } = await req.json();\n  await admin.from('user_roles').insert({ user_id, role });\n  return new Response('ok');"],
    ['update profiles is_admin', 'make-admin-user', "const { id, is_admin } = await req.json();\n  await admin.from('profiles').update({ is_admin }).eq('id', id);\n  return new Response('ok');"],
  ])('critical: %s', async (_n, name, body) => {
    const f = await scanFiles(fn(name, body));
    expect(sevs(f, 'edge-function-no-auth')).toEqual(['critical']);
  });
  it('critical: generateLink for an email chosen by the caller, link returned', async () => {
    const f = await scanFiles(fn('quick-login', "const { email } = await req.json();\n  const { data } = await admin.auth.admin.generateLink({ type: 'magiclink', email });\n  return Response.json({ link: data.properties.action_link, token: data.properties.hashed_token });"));
    expect(sevs(f, 'edge-function-no-auth').concat(sevs(f, 'edge-function-token-vending'))).toEqual(['critical']);
  });
  it.each([
    ['role is a fixed literal', 'signup', "const { email, password } = await req.json();\n  await admin.auth.admin.createUser({ email, password, app_metadata: { role: 'user' } });\n  return new Response('ok');"],
    ['caller is checked and must be admin', 'set-role', "const { data: { user } } = await admin.auth.getUser((req.headers.get('Authorization') ?? '').replace('Bearer ', ''));\n  if (!user || user.app_metadata?.role !== 'admin') return new Response('no', { status: 403 });\n  const { userId, role } = await req.json();\n  await admin.auth.admin.updateUserById(userId, { app_metadata: { role } });\n  return new Response('ok');"],
  ])('not the privilege-grant critical: %s', async (_n, name, body) => {
    const f = await scanFiles(fn(name, body));
    expect(byRule(f, 'edge-function-no-auth').filter((x) => x.severity === 'critical' && /privilege/i.test(x.description))).toEqual([]);
    if (/checked/.test(_n)) expect(byRule(f, 'edge-function-no-auth')).toEqual([]);
  });
});

describe('w3k item 2: hardcoded OTP / code / phone bypass that mints a session', () => {
  const code = '4' + '2' + '4' + '2' + '17';
  const phone = '+1' + '5550100' + '123';
  it.each([
    ['code literal then generateLink', 'verify-otp', `const { phone, code } = await req.json();\n  if (code === '${code}') {\n    const { data } = await admin.auth.admin.generateLink({ type: 'magiclink', email: phone + '@phone.local' });\n    return Response.json({ link: data.properties.action_link });\n  }\n  return new Response('bad', { status: 401 });`],
    ['code or phone literal then createUser', 'login-otp', `const { phone, otp } = await req.json();\n  if (otp === '${code}' || phone === '${phone}') {\n    const { data } = await admin.auth.admin.createUser({ phone, phone_confirm: true });\n    return Response.json({ user: data.user });\n  }\n  return new Response('bad', { status: 401 });`],
    ['literal list includes', 'verify-code', `const { code, email } = await req.json();\n  if (['${code}', '000000'].includes(code)) {\n    const { data } = await admin.auth.admin.generateLink({ type: 'magiclink', email });\n    return Response.json({ url: data.properties.action_link });\n  }\n  return new Response('bad', { status: 401 });`],
  ])('critical: %s', async (_n, name, body) => {
    const f = await scanFiles(fn(name, body));
    expect(sevs(f, 'auth-bypass-hardcoded-code')).toEqual(['critical']);
    expect(JSON.stringify(f)).not.toContain(code);
    expect(JSON.stringify(f)).not.toContain(phone);
  });
  it('critical in a Next route that signs a JWT', async () => {
    const f = await scanFiles({ 'app/api/auth/verify/route.ts': `import jwt from 'jsonwebtoken';\nexport async function POST(req: Request) {\n  const { code, phone } = await req.json();\n  if (code === '${code}') {\n    const token = jwt.sign({ sub: phone }, process.env.JWT_SECRET!);\n    return Response.json({ token });\n  }\n  return new Response('no', { status: 401 });\n}\n` });
    expect(sevs(f, 'auth-bypass-hardcoded-code')).toEqual(['critical']);
  });
  it.each([
    ['code compared with a stored value', 'verify-otp', "const { phone, code } = await req.json();\n  const { data: row } = await admin.from('otps').select('code').eq('phone', phone).single();\n  if (code === row.code) {\n    const { data } = await admin.auth.admin.generateLink({ type: 'magiclink', email: phone + '@phone.local' });\n    return Response.json({ link: data.properties.action_link });\n  }\n  return new Response('bad', { status: 401 });"],
    ['literal comparison but no session minted', 'verify-otp', `const { code } = await req.json();\n  if (code === '${code}') return new Response('hello');\n  return new Response('bad', { status: 401 });`],
    ['literal comparison on a non-request value', 'verify-otp', `const { email } = await req.json();\n  const mode = Deno.env.get('MODE');\n  if (mode === 'test') return new Response('t');\n  const { data } = await admin.auth.admin.generateLink({ type: 'magiclink', email });\n  return Response.json({ ok: !!data });`],
  ])('not reported: %s', async (_n, name, body) => {
    const f = await scanFiles(fn(name, body));
    expect(sevs(f, 'auth-bypass-hardcoded-code')).toEqual([]);
  });
});

describe('w3k item 3: open INSERT / UPDATE / DELETE policies for anon', () => {
  const sql = (policy: string, table = 'companies'): { relPath: string; source: string }[] => [
    { relPath: 'supabase/migrations/001.sql', source: `create table public.${table} (id uuid primary key, name text, website text);\nalter table public.${table} enable row level security;\n${policy}\n` },
  ];
  const sev = (policy: string, table?: string): string[] => analyzeRls(sql(policy, table), { supabase: true }).filter((i) => i.kind === 'permissive').map((i) => i.severity);
  it.each([
    ['FOR ALL to anon', 'create policy "open" on public.companies for all to anon using (true) with check (true);'],
    ['FOR DELETE to anon', 'create policy "open" on public.companies for delete to anon using (true);'],
    ['FOR UPDATE to public (no role)', 'create policy "open" on public.companies for update using (true) with check (true);'],
    ['FOR ALL with no roles', 'create policy "open" on public.companies using (true) with check (true);'],
  ])('critical: %s', (_n, p) => {
    expect(sev(p)).toContain('critical');
    expect(sev(p)).not.toContain('warning');
  });
  it('an open INSERT only (a form) stays a warning', () => {
    expect(sev('create policy "form" on public.companies for insert to anon with check (true);')).toEqual(['warning']);
  });
  it('signed-in-only writes are not anon-critical', () => {
    expect(sev('create policy "t" on public.companies for all to authenticated using (true) with check (true);')).not.toContain('critical');
  });
  it('a public read of a public-looking table stays below critical', () => {
    expect(sev('create policy "read" on public.companies for select to anon using (true);')).not.toContain('critical');
  });
  it('an anon-writable log table stays below critical', () => {
    expect(sev('create policy "w" on public.page_view_logs for all to anon using (true) with check (true);', 'page_view_logs')).not.toContain('critical');
  });
});

describe('w3k item 4: a pin/code/otp variable compared with a short word is not a hardcoded secret', () => {
  const comp = (cmp: string): Record<string, string> => ({ 'components/Preview.tsx': `'use client';\nimport { useState } from 'react';\nexport function Preview({ pin }: { pin: string }) {\n  const [x] = useState(0);\n  return <div style={{ left: ${cmp} ? 0 : x }} />;\n}\n` });
  it.each(["pin === 'head'", "'tail' === pin", "pin == 'center'", "pin === 'start'"])('quiet: %s', async (c) => {
    expect(sevs(await scanFiles(comp(c)), 'hardcoded-secret')).toEqual([]);
  });
  it('still critical for a long literal compared with an entered password', async () => {
    const pw = 'Zk39' + 'Qmx!27';
    const f = await scanFiles(comp(`pin === '${pw}'`));
    expect(sevs(f, 'hardcoded-secret')).toEqual(['critical']);
    expect(JSON.stringify(f)).not.toContain(pw);
  });
});

describe('w3k item 5: a route that reads the session cookie itself', () => {
  const route = (body: string): Record<string, string> => ({
    'package.json': JSON.stringify({ dependencies: { next: '14.0.0', react: '18.0.0' } }),
    'app/api/notes/route.ts': `import { cookies } from 'next/headers';\nimport { NextResponse } from 'next/server';\nimport { db } from '@/lib/db';\n${body}\n`,
    'lib/auth.ts': "export function requireAuth() { return true; }\n",
  });
  it('info when the handler looks up the account cookie and answers 401 without it', async () => {
    const f = await scanFiles(route("export async function POST(req: Request) {\n  const sid = cookies().get('account')?.value;\n  if (!sid) return NextResponse.json({ error: 'no' }, { status: 401 });\n  const acct = await db.account.findUnique({ where: { sid } });\n  if (!acct) return NextResponse.json({ error: 'no' }, { status: 401 });\n  await db.note.create({ data: { owner: acct.id } });\n  return NextResponse.json({ ok: true });\n}"));
    expect(sevs(f, 'missing-auth-route')).toEqual(['info']);
  });
  it('request.cookies.get with a session name and a redirect', async () => {
    const f = await scanFiles(route("export async function POST(request: Request) {\n  const token = (request as any).cookies.get('app_session')?.value;\n  if (!token) return NextResponse.redirect(new URL('/login', request.url));\n  await db.note.create({ data: { token } });\n  return NextResponse.json({ ok: true });\n}"));
    expect(sevs(f, 'missing-auth-route')).toEqual(['info']);
  });
  it('a route that never reads a cookie still warns', async () => {
    const f = await scanFiles(route("export async function POST(req: Request) {\n  const b = await req.json();\n  await db.note.create({ data: b });\n  return NextResponse.json({ ok: true });\n}"));
    expect(sevs(f, 'missing-auth-route')).toContain('warning');
  });
  it('reading an unrelated cookie (theme) does not silence it', async () => {
    const f = await scanFiles(route("export async function POST(req: Request) {\n  const theme = cookies().get('theme')?.value;\n  const b = await req.json();\n  await db.note.create({ data: { ...b, theme } });\n  return NextResponse.json({ ok: true });\n}"));
    expect(sevs(f, 'missing-auth-route')).toContain('warning');
  });
});

describe('w3k item 6: path traversal in a desktop app is labelled local', () => {
  it('electron main process note', async () => {
    const f = await scanFiles({
      'package.json': '{"name":"x","main":"electron/main.js","dependencies":{"electron":"^30.0.0"}}',
      'electron/main.js': "const { ipcMain } = require('electron');\nconst fs = require('fs');\nipcMain.handle('read', async (event, req) => {\n  const p = req.query.file;\n  return fs.readFileSync(p, 'utf8');\n});\nconst express = require('express');\nconst app = express();\napp.get('/f', (req, res) => { res.send(fs.readFileSync(req.query.file, 'utf8')); });\n",
    });
    const tr = byRule(f, 'path-traversal');
    expect(tr.length).toBeGreaterThan(0);
    for (const t of tr) {
      expect(t.severity).not.toBe('critical');
      expect(t.description).toMatch(/desktop|local/i);
    }
  });
});

describe('w3k: the new rule keeps critical under the proven-only tier', () => {
  it('auth-bypass-hardcoded-code is allowed to stay critical', () => {
    const { isCriticalAllowed } = require('../src/analysis/criticalTier');
    expect(isCriticalAllowed('auth-bypass-hardcoded-code')).toBe(true);
  });
});
