import { analyzeSql } from '../src/analysis/rls';
import { redirectJs } from '../src/analysis/web/redirect';
import { HistoryParser } from '../src/secrets/history';
import { scanFiles, byRule } from './w2-helpers';

const rlsRules = (files: Record<string, string>): string[] =>
  analyzeSql(Object.entries(files).map(([relPath, source]) => ({ relPath, source })), { supabase: true }).rls.filter((i) => i.kind === 'missing').map((i) => `${i.table}:${i.severity}`);

describe('w3a: rls-not-enabled looks at every SQL file', () => {
  const create = 'create table public.goals (id uuid primary key, user_id uuid, note text);\n';
  it('flags a table with no RLS anywhere', () => {
    expect(rlsRules({ 'db/schema.sql': create + 'alter table public.other enable row level security;' })).toEqual(['goals:critical']);
  });
  it('RLS enabled in another file clears it', () => {
    expect(rlsRules({ 'db/schema.sql': create, 'db/fix_security.sql': 'alter table public.goals enable row level security;' })).toEqual([]);
  });
  it('ALTER TABLE IF EXISTS before the CREATE in the same script still counts as enabled', () => {
    expect(rlsRules({ 'db/schema.sql': 'alter table if exists public.goals enable row level security;\n' + create + 'create table public.x (id int);\nalter table public.x enable row level security;' })).toEqual([]);
  });
});

describe('w3a: eval-usage in minified or vendored bundles', () => {
  const longLine = 'var a=1;' + 'a=a+1;'.repeat(500) + 'eval(code);';
  it('a bundle under public/ is info', async () => {
    const f = await scanFiles({ 'public/js/app.js': 'function r(c){\n  return eval(c);\n}\n' });
    expect(byRule(f, 'eval-usage').map((x) => x.severity)).toEqual(['info']);
  });
  it('a source file with a very long line (minified) is info', async () => {
    const f = await scanFiles({ 'src/legacy/app.js': longLine });
    expect(byRule(f, 'eval-usage').map((x) => x.severity).every((v) => v === 'info')).toBe(true);
  });
  it('a .min.js file is info', async () => {
    const f = await scanFiles({ 'lib/thing.min.js': 'function r(c){return eval(c)}' });
    expect(byRule(f, 'eval-usage').map((x) => x.severity)).toEqual(['info']);
  });
  it('eval of request data in source stays critical', async () => {
    const f = await scanFiles({ 'src/server.js': 'app.get("/x", (req, res) => { res.send(String(eval(req.query.q))); });\n' });
    expect(byRule(f, 'eval-usage').map((x) => x.severity)).toEqual(['critical']);
  });
});

describe('w3a: open redirect built from the Host / Origin header of the same request', () => {
  const r = (src: string) => redirectJs('pages/api/share.ts', src).map((f) => f.severity);
  it('Host + scheme header + encoded id is not flagged', () => {
    expect(r("export default function h(req, res) { const host = req.headers.host; const proto = req.headers['x-forwarded-proto'] || 'https'; res.redirect(302, `${proto}://${host}/p/${encodeURIComponent(String(req.query.id))}`); }")).toEqual([]);
    expect(r("export default function h(req, res) { const origin = req.headers.origin || ('https://' + req.headers.host); res.redirect(`${origin}/p/${encodeURIComponent(req.query.id)}`); }")).toEqual([]);
    expect(r("export default function h(req, res) { const url = `https://${req.headers['x-forwarded-host'] ?? req.headers.host}/s?x=${req.query.id}`; res.writeHead(302, { Location: url }); res.end(); }")).toEqual([]);
  });
  it('a query parameter as the target stays critical', () => {
    expect(r('export default function h(req, res) { res.redirect(req.query.next); }')).toEqual(['critical']);
    expect(r('export default function h(req, res) { res.redirect(`https://${req.query.host}/x`); }')).toEqual(['critical']);
  });
});

describe('w3a: SECURITY DEFINER functions with a role / owner check', () => {
  const T = 'create table public.articles (id uuid primary key, owner_id uuid, body text); alter table public.articles enable row level security;\n';
  const sev = (fn: string): string[] => analyzeSql([{ relPath: 'm/1.sql', source: T + fn }], { supabase: true }).objects.filter((o) => o.rule === 'security-definer-rls-bypass').map((o) => o.severity);
  it('an ownership helper gate means no critical bypass', () => {
    expect(sev("create function public.read_article(a uuid) returns setof public.articles language plpgsql security definer set search_path = public as $$ begin if not public.is_article_owner(a) then raise exception 'no'; end if; return query select * from articles where id = a; end $$;")).toEqual([]);
  });
  it('an explicit role comparison and an unauthorised raise mean no critical bypass', () => {
    expect(sev("create function public.all_articles(u uuid) returns setof public.articles language plpgsql security definer set search_path = public as $$ declare v_role text; begin select role into v_role from public.profiles where id = u; if v_role not in ('superadmin') then raise exception 'not authorized'; end if; return query select * from articles; end $$;")).toEqual([]);
  });
  it('no check at all stays critical', () => {
    expect(sev('create function public.read_article(a uuid) returns setof public.articles language sql security definer set search_path = public as $$ select * from articles where owner_id = a $$;')).toEqual(['critical']);
  });
});

describe('w3a: generated keys in committed build output (history)', () => {
  const KEY = 'k' + 'Z9'.repeat(16) + 'ab';
  const feed = (file: string, line: string) => {
    const p = new HistoryParser();
    for (const l of ['\x01abc1234', `+++ b/${file}`, line]) p.feed(l);
    return p.hits;
  };
  it('marks hits under .next and Next.js preview keys as generated', () => {
    const l = `+  "previewModeSigningKey": "${KEY}",`;
    expect(feed('.next/prerender-manifest.json', l).every((h) => h.generated)).toBe(true);
    expect(feed('app/cache.json', l).every((h) => h.generated)).toBe(true);
  });
  it('a real credential in a source file is not generated', () => {
    const hits = feed('src/config.js', `+const apiSecret = "${'s' + 'k_' + 'live_' + 'aB3dE5gH7jK9mN2pR4tV6xZ8'}";`);
    expect(hits.length).toBeGreaterThan(0);
    expect(hits.some((h) => !h.generated)).toBe(true);
  });
});
