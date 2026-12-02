import { analyzeRls } from '../src/analysis/rls';
import { realLowSecretSpans } from '../src/secrets/precision';
import { scanFiles } from './w2-helpers';

const hits = async (files: Record<string, string>, rule: string) => (await scanFiles(files)).filter((f) => f.rule === rule).map((f) => `${f.severity}:${f.line}`);
const rls = (files: Array<[string, string]>) => analyzeRls(files.map(([relPath, source]) => ({ relPath, source })), { supabase: true }).filter((i) => i.kind === 'permissive');

describe('w1l xss-sink: escaped / numeric values, backup copies', () => {
  const live = `const Widget = {
  _escapeHTML(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML; },
  show(div, term) { div.innerHTML = \`<b>\${this._escapeHTML(term)}</b>\`; },
  list(el, rows) {
    el.innerHTML = rows.map((v) => {
      const lat = v.place.lat;
      const link = lat ? '<a href="m?d=' + lat + ',' + v.place.lon_x + '">map</a>' : '';
      return '<li onclick="Go(\\'' + v.item_id + '\\')">' + Utils.escapeHTML(v.name) + link + '</li>';
    }).join('');
  },
};`;
  it('does not flag a value passed through an underscore-prefixed escaper, ids and coordinates', async () => {
    expect(await hits({ 'public/widget.js': live }, 'xss-sink')).toEqual([]);
  });
  it('still flags an unescaped dynamic value', async () => {
    const r = await hits({ 'public/widget.js': "const W = { show(div, rows) { div.innerHTML = rows.map((v) => '<li>' + v.name + '</li>').join(''); } };" }, 'xss-sink');
    expect(r.length).toBe(1);
    expect(r[0]).toMatch(/^(warning|critical):/);
  });
  it('still flags request data as critical', async () => {
    const r = await hits({ 'server/page.js': 'function h(req, res) { res.send(1); document.body.innerHTML = req.query.q; }' }, 'xss-sink');
    expect(r[0]).toMatch(/^critical:/);
  });
  it('a local binding inside the callback is followed (unsafe one stays flagged)', async () => {
    const r = await hits({ 'public/w.js': "const W = { show(el, rows) { el.innerHTML = rows.map((v) => { const n = v.name; return '<i>' + n + '</i>'; }).join(''); } };" }, 'xss-sink');
    expect(r.length).toBe(1);
  });
  it('a backup / test copy of a file is at most info', async () => {
    const code = "const W = { show(el, rows) { el.innerHTML = rows.map((v) => '<i>' + v.name + '</i>').join(''); } };";
    for (const p of ['public/w.backup.js', 'public/w-test.js', 'backup/w.js']) {
      const r = await hits({ [p]: code }, 'xss-sink');
      expect(r).toEqual(['info:1']);
    }
    expect((await hits({ 'public/w.js': code }, 'xss-sink'))[0]).toMatch(/^warning/);
  });
  it('a long markup template whose only dynamic part is escaped is not critical', async () => {
    const body = Array.from({ length: 60 }, (_, i) => `<p class="row-${i}">Enter your message and input below</p>`).join('\n');
    const r = await hits({ 'public/long.js': `const W = { show(div, t) {\n div.innerHTML = \`\n${body}\n<b>\${this._escapeHTML(t)}</b>\${items.map(c => \`<option>\${c.modulo}</option>\`).join('')}\`;\n } };` }, 'xss-sink');
    expect(r.every((x) => !x.startsWith('critical'))).toBe(true);
  });
});

describe('w1l sql-injection: logs and generators', () => {
  it('SQL text inside console.log is not a sink', async () => {
    const src = "export async function load(user) {\n  console.log('query', { userId: user.id, query: 'SELECT * FROM journeys WHERE userId = ' + user.id });\n}\n";
    expect(await hits({ 'src/screen.ts': src }, 'sql-injection')).toEqual([]);
  });
  it('the same string passed to a database call still fires', async () => {
    const src = "export async function load(db, user) {\n  return db.query('SELECT * FROM journeys WHERE userId = ' + user.id);\n}\n";
    expect((await hits({ 'src/screen.ts': src }, 'sql-injection')).length).toBe(1);
  });
  it('a generator script that writes SQL text to a file is at most info', async () => {
    const src = "const fs = require('fs');\nconst t = 'items';\nconst q = `SELECT * FROM public.${t} WHERE id = $1;`;\nfs.writeFileSync('out.sql', q);\n";
    const r = await hits({ 'scripts/gen.js': src }, 'sql-injection');
    expect(r.every((x) => x.startsWith('info'))).toBe(true);
  });
});

describe('w1l rls-permissive-policy: stated public reads, lookups, sign-up inserts', () => {
  const profiles = 'create table public.vendor_profiles (id uuid primary key, user_id uuid, name text);\nalter table public.vendor_profiles enable row level security;\n';
  it('a select using (true) that a comment calls public is info', () => {
    const i = rls([['supabase/migrations/1.sql', profiles + '-- Public read access for vendor profiles\ncreate policy "vendors readable" on public.vendor_profiles for select using (true);\n']]);
    expect(i.map((x) => x.severity)).toEqual(['info']);
  });
  it('a Turkish "everyone can read" comment counts', () => {
    const i = rls([['supabase/migrations/1.sql', 'create table public.announcements (id uuid primary key, body text);\nalter table public.announcements enable row level security;\n-- Herkes okuyabilir (SELECT)\ncreate policy a_all on public.announcements for select using (true);\n']]);
    expect(i.every((x) => x.severity === 'info')).toBe(true);
  });
  it('update / delete / all with using (true) is never softened by a public comment', () => {
    for (const cmd of ['update', 'delete', 'all']) {
      const i = rls([['supabase/migrations/1.sql', profiles + `-- public data\ncreate policy p on public.vendor_profiles for ${cmd} using (true);\n`]]);
      expect(i.length).toBe(1);
      expect(i[0]!.severity).not.toBe('info');
    }
  });
  it('an open invitation read stays critical even if the policy says anyone', () => {
    const i = rls([['supabase/migrations/1.sql', 'create table public.user_invitations (id uuid primary key, email text, token text);\nalter table public.user_invitations enable row level security;\n-- Anyone can view invitations\ncreate policy "Anyone can view" on public.user_invitations for select using (true);\n']]);
    expect(i.map((x) => x.severity)).toEqual(['critical']);
  });
  it('a table with a private column stays critical even when the policy says public', () => {
    const i = rls([['supabase/migrations/1.sql', 'create table public.profiles (user_id uuid primary key, display_name text, email text);\nalter table public.profiles enable row level security;\ncreate policy "profiles are public" on public.profiles for select using (true);\n']]);
    expect(i[0]!.severity).toBe('critical');
    const priv = rls([['supabase/migrations/1.sql', 'create table public.customers (id uuid primary key, email text, user_id uuid);\nalter table public.customers enable row level security;\ncreate policy r on public.customers for select using (true);\n']]);
    expect(priv[0]!.severity).toBe('critical');
  });
  it('a sign-up insert into a root table with no owner column is info; a child table insert stays a warning', () => {
    const root = rls([['supabase/migrations/1.sql', 'create table public.households (id uuid primary key, name text);\nalter table public.households enable row level security;\ncreate policy "Create a household" on public.households for insert to authenticated with check (true);\n']]);
    expect(root.map((x) => x.severity)).toEqual(['info']);
    const child = rls([['supabase/migrations/1.sql', 'create table public.donation_items (id uuid primary key, donation_id uuid, qty int);\nalter table public.donation_items enable row level security;\ncreate policy "add items" on public.donation_items for insert to authenticated with check (true);\n']]);
    expect(child.map((x) => x.severity)).toEqual(['warning']);
  });
});

describe('w1l possible-hardcoded-secret: rename maps', () => {
  const key = (k: string, v: string) => realLowSecretSpans('scripts/fix-imports.js', `  ${k}: "${v}",`).spans.length;
  it('CamelCase identifier values in a map are not secrets', () => {
    expect(key('ResetPasswordData', 'IResetPasswordData')).toBe(0);
    expect(key('LoginCredentials', 'ILoginCredentials')).toBe(0);
    expect(key('AuthSessionToken', 'IAuthSessionToken')).toBe(0);
  });
  it('a credential-shaped value under a secret name still fires', () => {
    expect(key('apiSecret', 'kJ8xQ2mZp9Lr4TfW7vNc')).toBe(1);
    expect(key('password', 'CorrectHorseBattery')).toBe(1);
  });
});

describe('w1l server-action-no-auth: cookie-bound Supabase client on an RLS table', () => {
  const helper = "import { createServerClient } from '@supabase/ssr'\nimport { cookies } from 'next/headers'\nexport async function createClient() { const c = await cookies(); return createServerClient(process.env.URL!, process.env.ANON!, { cookies: { getAll: () => c.getAll() } }) }\n";
  const action = "'use server'\nimport { createClient } from '@/lib/supabase/server'\nexport async function toggle(id: string, v: boolean) {\n  const supabase = await createClient()\n  await supabase.from('items').update({ done: v }).eq('id', id)\n}\n";
  const sql = 'create table public.items (id uuid primary key, done boolean);\nalter table public.items enable row level security;\ncreate policy own on public.items for all using (auth.uid() is not null);\n';
  it('is info when the helper is cookie-bound and the table has RLS', async () => {
    expect(await hits({ 'lib/supabase/server.ts': helper, 'app/items/actions.ts': action, 'supabase/schema.sql': sql }, 'server-action-no-auth')).toEqual(['info:5']);
  });
  it('stays a warning without RLS in the project', async () => {
    expect((await hits({ 'lib/supabase/server.ts': helper, 'app/items/actions.ts': action }, 'server-action-no-auth'))[0]).toMatch(/^warning/);
  });
  it('stays a warning when the helper uses the service role', async () => {
    const admin = helper.replace('process.env.ANON!', 'process.env.SUPABASE_SERVICE_ROLE_KEY!');
    expect((await hits({ 'lib/supabase/server.ts': admin, 'app/items/actions.ts': action, 'supabase/schema.sql': sql }, 'server-action-no-auth'))[0]).toMatch(/^warning/);
  });
  it('a prisma write keeps the warning', async () => {
    const r = await hits({ 'app/items/actions.ts': "'use server'\nimport { prisma } from '@/db'\nexport async function rm(id: string) {\n  await prisma.item.delete({ where: { id } })\n}\n", 'supabase/schema.sql': sql }, 'server-action-no-auth');
    expect(r[0]).toMatch(/^warning/);
  });
});
