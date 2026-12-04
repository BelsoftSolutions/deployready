import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';
import { analyzeRls } from '../src/analysis/rls';
import { analyzeSupabaseObjects } from '../src/analysis/postgres/deep';
import { replayMigrations } from '../src/analysis/postgres/model';
import { analyzeEdgeFunctions, parseFunctionsToml } from '../src/supabase/edgeFunctions';

async function scan(files: Record<string, string>, rule: string): Promise<string[]> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w1b-'));
  for (const [rel, src] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), src);
  }
  const out = (await VulnerabilityDetector.scan(root)).filter((f) => f.rule === rule).map((f) => f.severity);
  fs.rmSync(root, { recursive: true, force: true });
  return out;
}

const ADMIN = "import { createClient } from '@supabase/supabase-js';\nexport const admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\n";

describe('w1b: supabase-service-role fires only where a browser bundle can hold the key', () => {
  const sr = (file: string, src: string) => scan({ [file]: src }, 'supabase-service-role');
  it('skips env validators, scripts, tests, workers and server routes', async () => {
    expect(await sr('src/env.ts', "import { z } from 'zod';\nexport const env = z.object({ SUPABASE_SERVICE_ROLE_KEY: z.string() }).parse(process.env);\n")).toEqual([]);
    expect(await sr('src/env.mjs', "import { createEnv } from '@t3-oss/env-nextjs';\nexport const env = createEnv({ server: { SUPABASE_SERVICE_ROLE_KEY: z.string() }, runtimeEnv: { SUPABASE_SERVICE_ROLE_KEY: process.env.SUPABASE_SERVICE_ROLE_KEY } });\n")).toEqual([]);
    expect(await sr('scripts/seed.ts', ADMIN)).toEqual([]);
    expect(await sr('tests/setup.ts', ADMIN)).toEqual([]);
    expect(await sr('src/lib/__mocks__/supabase.ts', ADMIN)).toEqual([]);
    expect(await sr('workers/sync/index.ts', ADMIN)).toEqual([]);
    expect(await sr('app/api/admin/route.ts', ADMIN)).toEqual([]);
  });
  it('still detects a client component and a public env name', async () => {
    expect(await sr('components/Admin.tsx', "'use client';\n" + ADMIN)).toEqual(['warning']);
    expect(await sr('src/lib/db.ts', ADMIN + 'window.__db = admin;\n')).toEqual(['warning']);
    expect(await sr('src/lib/supabase.ts', 'export const k = import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY;\n')).toEqual(['critical']);
    expect(await sr('lib/client.ts', 'export const k = process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY;\n')).toEqual(['critical']);
  });
  it('an ambiguous module that reads an unprefixed env name is info', async () => {
    expect(await sr('lib/admin.ts', ADMIN)).toEqual(['info']);
  });
});

describe('w1b: cors-wildcard needs credentials or cookie sessions to be a warning', () => {
  const cors = (file: string, src: string) => scan({ [file]: src }, 'cors-wildcard');
  const STAR = "res.setHeader('Access-Control-Allow-Origin', '*');\n";
  it('is info for bearer-token / public APIs and mock servers', async () => {
    expect(await cors('server.js', STAR)).toEqual(['info']);
    expect(await cors('server.js', "app.use(cors({ origin: '*' }));\n")).toEqual(['info']);
    expect(await cors('mocks/server.js', STAR + "res.setHeader('Access-Control-Allow-Credentials', 'true');\n")).toEqual(['info']);
    expect(await cors('supabase/functions/_shared/cors.ts', STAR)).toEqual(['info']);
  });
  it('stays a warning with credentials or a cookie session', async () => {
    expect(await cors('server.js', "app.use(cors({ origin: '*', credentials: true }));\n")).toEqual(['warning']);
    expect(await cors('server.js', STAR + "res.setHeader('Access-Control-Allow-Credentials', 'true');\n")).toEqual(['warning']);
    expect(await cors('server.js', STAR + "const session = require('express-session');\n")).toEqual(['warning']);
    expect(await cors('api.js', STAR + 'const sid = req.cookies.sid;\n')).toEqual(['warning']);
  });
});

describe('w1b: security-definer-exposed', () => {
  const sev = (sql: string) =>
    analyzeSupabaseObjects(replayMigrations([{ relPath: 'supabase/migrations/001.sql', source: sql }]), { supabase: true, config: {} })
      .filter((i) => i.rule === 'security-definer-exposed')
      .map((i) => i.severity);
  const HEAD = "language plpgsql security definer set search_path = ''";
  it('is info for a void no-op, a catalogue read, and a caller-checked function (also pg_dump quoting)', () => {
    expect(sev(`create function public.ping() returns void ${HEAD} as $$ begin perform 1; end; $$;`)).toEqual(['info']);
    expect(sev(`CREATE FUNCTION "public"."ping"() RETURNS "void" LANGUAGE "plpgsql" SECURITY DEFINER SET "search_path" TO '' AS $$ begin perform 1; end; $$;`)).toEqual(['info']);
    expect(
      sev(`create table public.categories (id int primary key, name text);
        create function public.n() returns bigint language sql security definer set search_path = '' as $$ select count(*) from public.categories $$;`),
    ).toEqual(['info']);
    expect(sev(`create function public.mine() returns void ${HEAD} as $$ begin delete from public.t where user_id = auth.uid(); end; $$;`)).toEqual(['info']);
  });
  it('still warns for an anon-callable function that deletes or inserts with no caller check', () => {
    expect(sev(`create table public.t (id int primary key); create function public.purge() returns void ${HEAD} as $$ begin delete from public.t; end; $$;`)).toEqual(['warning']);
    expect(sev(`create function public.add() returns void ${HEAD} as $$ begin insert into public.log (a) values (1); end; $$;`)).toEqual(['warning']);
    expect(sev(`CREATE TABLE "public"."t" ("id" int); CREATE FUNCTION "public"."purge"() RETURNS "void" LANGUAGE "plpgsql" SECURITY DEFINER SET "search_path" TO '' AS $$ begin delete from public.t; end; $$;`)).toEqual(['warning']);
  });
});

describe('w1b: rls-permissive-policy public-by-design signal', () => {
  const run = (sql: string) => analyzeRls([{ relPath: 'supabase/migrations/001.sql', source: sql }], { supabase: true }).filter((i) => i.kind === 'permissive');
  const tbl = (name: string, cols: string, policy: string, cmd = 'select', comment = '') =>
    `create table public.${name} (id bigint primary key, ${cols});\nalter table public.${name} enable row level security;\n${comment}create policy "${policy}" on public.${name} for ${cmd} using (true)${cmd === 'select' ? '' : ' with check (true)'};\n`;
  it('lowers one level and says why for catalogue / by-design tables', () => {
    const jobs = run(tbl('jobs', 'title text', 'Anyone can view jobs'));
    expect(jobs.map((i) => [i.severity, Boolean(i.publicByDesign)])).toEqual([['info', true]]);
    // policy / comment signal on an unlisted table name, profiles without a user column
    expect(run(tbl('profiles', 'display_name text', 'Public profiles are viewable by everyone')).map((i) => i.severity)).toEqual(['info']);
    expect(run(tbl('widgets', 'name text', 'read', 'select', '-- public: anyone can browse widgets\n')).map((i) => i.severity)).toEqual(['info']);
    expect(run(tbl('page_views', 'path text', 'track', 'insert')).map((i) => i.severity)).toEqual(['info']);
    expect(run(tbl('analytics_events', 'name text', 'track', 'insert')).map((i) => i.severity)).toEqual(['info']);
    // pg_dump quoting
    expect(run('CREATE TABLE "public"."jobs" ("id" bigint NOT NULL, "title" "text");\nALTER TABLE "public"."jobs" ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "Anyone can view jobs" ON "public"."jobs" FOR SELECT USING (true);\n').map((i) => i.severity)).toEqual(['info']);
  });
  it('is never public by design with a user column or a payments / identity name', () => {
    expect(run(tbl('bookmarks', 'user_id uuid', 'public bookmarks', 'all')).map((i) => i.severity)).toEqual(['critical']);
    expect(run(tbl('orders', 'total int', 'public orders')).map((i) => i.severity)).toEqual(['critical']);
    for (const t of ['payments', 'invoices', 'sessions', 'tokens', 'roles_grants', 'invites', 'promo_codes', 'messages', 'credentials', 'api_keys']) {
      expect(run(tbl(t, 'x text', 'public read', 'select', '-- public\n')).map((i) => i.severity)).not.toContain('info');
    }
    // writes into a catalogue are not by design
    expect(run(tbl('products', 'name text', 'anyone can add', 'insert')).map((i) => i.severity)).toEqual(['warning']);
  });
});

describe('w1b: edge-function-no-auth', () => {
  const toml = (n: string) => `[functions.${n}]\nverify_jwt = false\n`;
  const run = (name: string, src: string) =>
    analyzeEdgeFunctions('supabase/config.toml', parseFunctionsToml(toml(name)), [{ relPath: `supabase/functions/${name}/index.ts`, source: src }]).findings.map((f) => f.severity);
  const SERVICE = "const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n";
  it('is info when there is no service-role client and nothing is written', () => {
    expect(run('list-plans', "const c = createClient(u, Deno.env.get('SUPABASE_ANON_KEY')!); Deno.serve(async () => { await c.from('plans').select('*'); return new Response('ok'); });")).toEqual(['info']);
  });
  it('keeps warning for anon-key writes and critical for service-role functions', () => {
    expect(run('track', "const c = createClient(u, k); Deno.serve(async () => { await c.from('events').insert({}); return new Response('ok'); });")).toEqual(['warning']);
    expect(run('ai-summary', SERVICE + "Deno.serve(async (req) => { const { id } = await req.json(); await admin.from('docs').update({ s: 1 }).eq('id', id); return new Response('ok'); });")).toEqual(['critical']);
    expect(run('cron-cleanup', SERVICE + "Deno.serve(async () => { await admin.from('sessions').delete().lt('a', 1); return new Response('ok'); });")).toEqual(['critical']);
  });
  it('a rate-limited coupon / guest-checkout flow with the service role is info; one with no proof of public intent is a warning', () => {
    expect(run('validate-coupon', SERVICE + "Deno.serve(async (req) => { if (tooMany(req)) return new Response('Too many requests', { status: 429 }); const { code } = await req.json(); await admin.from('coupons').select('*').eq('code', code); return new Response('ok'); });")).toEqual(['info']);
    expect(run('guest-checkout', SERVICE + "// rate limit per ip\nDeno.serve(async (req) => { await admin.from('orders').insert({}); return new Response('ok'); });")).toEqual(['info']);
    // no rate limit and no one-time input: a warning (public flow by name), not critical
    expect(run('guest-checkout', SERVICE + "Deno.serve(async (req) => { await admin.from('orders').insert({}); return new Response('ok'); });")).toEqual(['warning']);
  });
});
