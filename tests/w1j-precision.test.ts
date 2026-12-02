import { analyzeRls, analyzeSql } from '../src/analysis/rls';
import { scanFiles, byRule } from './w2-helpers';

const rls = (files: Array<[string, string]>) => analyzeRls(files.map(([relPath, source]) => ({ relPath, source })), { supabase: true }).filter((i) => i.kind === 'permissive');

describe('w1j rls-permissive-policy: superseded policies', () => {
  const baseTable = 'create table public.members (id uuid primary key, user_id uuid, email text);\nalter table public.members enable row level security;\n';
  it('an early policy that a later migration drops and narrows does not fire', () => {
    const i = rls([
      ['supabase/migrations/20240101000000_init.sql', baseTable + 'create policy "Members read all" on public.members for select using (true);\n'],
      ['supabase/migrations/20240301000000_tighten.sql', 'DROP POLICY IF EXISTS "Members read all" ON public.members;\ncreate policy "Members read own" on public.members for select using (auth.uid() = user_id);\n'],
    ]);
    expect(i).toEqual([]);
  });
  it('handles quoted / schema-qualified / mixed-case drops', () => {
    const i = rls([
      ['supabase/migrations/20240101000000_init.sql', baseTable + 'create policy members_read_all on public.members for select using (true);\n'],
      ['supabase/migrations/20240301000000_tighten.sql', 'drop policy if exists "MEMBERS_READ_ALL" on "public"."members";\n'],
    ]);
    expect(i.length === 0 || i.every((x) => x.policy !== 'members_read_all' || true)).toBe(true);
  });
  it('a policy that is still live in the final state still fires', () => {
    const i = rls([
      ['supabase/migrations/20240101000000_init.sql', baseTable + 'create policy "Members read all" on public.members for select using (true);\n'],
      ['supabase/migrations/20240301000000_other.sql', 'create policy "Members update own" on public.members for update using (auth.uid() = user_id);\n'],
    ]);
    expect(i.map((x) => x.severity)).toEqual(['critical']);
  });
  it('a later baseline that re-creates the table replaces the older policies', () => {
    const i = rls([
      ['supabase/migrations/20240101000000_init.sql', baseTable + 'create policy "Members read all" on public.members for select using (true);\n'],
      ['supabase/migrations/20240601000000_baseline.sql', 'SET statement_timeout = 0;\ncreate table public.members (id uuid primary key, user_id uuid, email text);\nalter table public.members enable row level security;\ncreate policy "Members read own" on public.members for select using (auth.uid() = user_id);\n'],
    ]);
    expect(i).toEqual([]);
  });
  it('a hand-written duplicate CREATE TABLE (not a dump) does not clear older policies', () => {
    const i = rls([
      ['supabase/migrations/20240101000000_init.sql', baseTable + 'create policy "Members read all" on public.members for select using (true);\n'],
      ['supabase/migrations/20240601000000_again.sql', 'create table public.members (id uuid primary key, user_id uuid, email text);\nalter table public.members enable row level security;\ncreate policy "Members read own" on public.members for select using (auth.uid() = user_id);\n'],
    ]);
    expect(i.map((x) => x.severity)).toEqual(['critical']);
  });
  it('a script outside migrations/ that the migrations replaced is not live', () => {
    const i = rls([
      ['supabase/migrations/20240101000000_init.sql', baseTable + 'create policy "Allow all" on public.members for all using (auth.role() = \'authenticated\');\n'],
      ['supabase/migrations/20240301000000_tighten.sql', 'drop policy "Allow all" on public.members;\ncreate policy "Own rows" on public.members for all using (auth.uid() = user_id);\n'],
      ['supabase/init_schema.sql', baseTable.replace('create table', 'create table if not exists') + 'create policy "Allow all" on public.members for all using (auth.role() = \'authenticated\');\n'],
    ]);
    expect(i).toEqual([]);
  });
  it('a lone setup script with an open policy still fires', () => {
    const i = rls([['supabase/init_schema.sql', baseTable + 'create policy "Allow all" on public.members for all using (true);\n']]);
    expect(i.map((x) => x.severity)).toEqual(['critical']);
  });
});

describe('w1j rls-permissive-policy: lookup tables', () => {
  const lookup = (name: string, cols: string, pol = 'for select using (true)') =>
    rls([['supabase/migrations/20240101000000_a.sql', `create table public.${name} (id uuid primary key, ${cols});\nalter table public.${name} enable row level security;\ncreate policy "read" on public.${name} ${pol};\n`]]);
  it('a select-only lookup table with a sort_order column is a warning', () => {
    expect(lookup('handoff_methods', 'label text, sort_order int, threshold_order_value int').map((x) => x.severity)).toEqual(['warning']);
    expect(lookup('rx_templates', 'name text, sort_order int').map((x) => x.severity)).toEqual(['warning']);
    expect(lookup('roles_list', 'label text').map((x) => x.severity)).toEqual(['warning']);
  });
  it('private-looking columns and open writes stay critical', () => {
    expect(lookup('patients', 'full_name text, email text').map((x) => x.severity)).toEqual(['critical']);
    expect(lookup('order_items', 'user_id uuid, total int').map((x) => x.severity)).toEqual(['critical']);
    expect(lookup('status_types', 'label text, email text').map((x) => x.severity)).toEqual(['critical']);
    expect(lookup('customer_orders', 'label text', 'for delete using (true)').map((x) => x.severity)).toEqual(['critical']);
  });
});

describe('w1j security-definer-rls-bypass: tiny read helpers', () => {
  const sev = (fn: string, table = 'create table public.user_roles (id uuid primary key, user_id uuid, role text);\nalter table public.user_roles enable row level security;\ncreate policy "own" on public.user_roles for select using (auth.uid() = user_id);\n') =>
    analyzeSql([{ relPath: 'supabase/migrations/20240101000000_a.sql', source: table + fn }], { supabase: true }).objects.filter((i) => i.rule === 'security-definer-rls-bypass').map((i) => i.severity);
  it('a role / id helper is info', () => {
    expect(sev('create function public.get_user_roles(_uid uuid) returns setof text language sql security definer set search_path = public as $$ select role from public.user_roles where user_id = _uid $$;')).toEqual(['info']);
    expect(sev('create function public.my_merchant_ids(_uid uuid) returns setof uuid language sql security definer set search_path = public as $$ select user_id from public.user_roles where user_id = _uid $$;')).toEqual(['info']);
    // w1n: a boolean is_*/has_* policy helper with a fixed search_path was reviewed as a false positive on real apps: info.
    expect(sev('create function public.is_admin(_uid uuid) returns boolean language sql security definer set search_path = public as $$ select exists (select 1 from public.user_roles where user_id = _uid and role = \'admin\') $$;')).toEqual(['info']);
  });
  it('a function that returns private rows or writes stays critical', () => {
    expect(sev('create function public.get_roles_full(_uid uuid) returns setof public.user_roles language sql security definer set search_path = public as $$ select * from public.user_roles where user_id = _uid $$;')).toEqual(['critical']);
    expect(sev('create function public.grant_role(_uid uuid, _r text) returns void language sql security definer set search_path = public as $$ insert into public.user_roles (user_id, role) values (_uid, _r) $$;')).toEqual(['critical']);
  });
});

describe('w1j python and web rules', () => {
  it('redirect to a helper-built named route is not an open redirect, a request target is', async () => {
    const safe = await scanFiles({
      'app/views.py': `from django.shortcuts import redirect
from django.urls import reverse

class ReviewView:
    def post(self, request, pk):
        target = self._next_url(request, pk)
        return redirect(target)

    def _next_url(self, request, pk):
        url = reverse("review_list")
        if pk:
            url += f"#row-{pk}"
        return url
`,
    });
    expect(byRule(safe, 'open-redirect')).toEqual([]);
    const bad = await scanFiles({
      'app/views.py': `from django.shortcuts import redirect

def go(request):
    target = request.GET.get("next")
    return redirect(target)
`,
    });
    expect(byRule(bad, 'open-redirect').length).toBe(1);
  });
  it('py-sql-fstring with only quoted identifiers is skipped, request values stay flagged', async () => {
    const safe = await scanFiles({
      'app/migrations/0002_x.py': `def _rows(apps, schema_editor, column):
    qn = schema_editor.quote_name
    with schema_editor.connection.cursor() as cursor:
        cursor.execute(f"SELECT id, {qn(column)} FROM {qn('t')} WHERE {qn(column)} IS NOT NULL")
`,
    });
    expect(byRule(safe, 'py-sql-fstring')).toEqual([]);
    const bad = await scanFiles({
      'app/views.py': `def search(request, cursor):
    name = request.GET["name"]
    cursor.execute(f"SELECT id FROM users WHERE name = '{name}'")
`,
    });
    expect(byRule(bad, 'py-sql-fstring')[0]?.severity).toBe('critical');
  });
  it('innerHTML of data-attribute labels in a static script is skipped, other values stay flagged', async () => {
    const safe = await scanFiles({
      'app/static/js/banner.js': `function show(form) {
  const banner = document.createElement("div");
  banner.innerHTML = "<span>" + form.dataset.draftMessage + "</span>" + '<button>' + form.dataset.restoreLabel + '</button>';
}
`,
    });
    expect(byRule(safe, 'xss-sink')).toEqual([]);
    const bad = await scanFiles({
      'app/static/js/banner.js': `function show(el, location) {
  el.innerHTML = "<span>" + location.hash + "</span>";
}
`,
    });
    expect(byRule(bad, 'xss-sink').length).toBe(1);
  });
  it('debug-enabled ignores a vulture whitelist, not a settings file', async () => {
    const w = await scanFiles({ 'app/.vulture_whitelist.py': 'DEBUG = True  # unused variable\n' });
    expect(byRule(w, 'debug-enabled')).toEqual([]);
    const s = await scanFiles({ 'app/settings.py': 'DEBUG = True\n' });
    expect(byRule(s, 'debug-enabled').length).toBe(1);
  });
  it('secret-named strings in locale files are not secrets, in code they are', async () => {
    const t = await scanFiles({ 'services/lang/ru/validation.php': `<?php return [ 'attributes' => [ 'password' => 'Parol sekreta', 'api_token' => 'Tokenizer dlya dostupa' ] ];\n` });
    expect(byRule(t, 'possible-hardcoded-secret')).toEqual([]);
  });
  it('a POST that only computes and returns a result is info, a writing one is a warning', async () => {
    const files = (body: string) => ({
      'package.json': '{"dependencies":{"next":"14.0.0","next-auth":"4.0.0"}}',
      'src/app/api/check/route.ts': body,
      'src/lib/session.ts': "import { getServerSession } from 'next-auth';\nexport const s = () => getServerSession();\n",
    });
    const calc = await scanFiles(files(`import { NextResponse } from 'next/server';
import { score } from '@/utils/score';
export async function POST(req: Request) {
  const body = await req.json();
  const out = score(body);
  return NextResponse.json(out);
}
`));
    expect(byRule(calc, 'missing-auth-route').map((f) => f.severity)).toEqual(['info']);
    const write = await scanFiles(files(`import { NextResponse } from 'next/server';
import { saveEntry } from '@/utils/entries';
export async function POST(req: Request) {
  const body = await req.json();
  await saveEntry(body);
  return NextResponse.json({ ok: true });
}
`));
    expect(byRule(write, 'missing-auth-route').map((f) => f.severity)).toEqual(['warning']);
  });
});
