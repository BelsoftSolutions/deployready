import { scanFiles } from './w2-helpers';
import { capRepeatedCriticals } from '../src/analysis/groupNotes';
import type { Finding } from '../src/types';

const inj = `import pg from 'pg';\nconst client = new pg.Client();\nexport async function run(id) { return client.query("select * from t where id = " + id); }\n`;
const injReq = `import pg from 'pg';\nconst client = new pg.Client();\nexport async function GET(req) { const id = req.query.id; return client.query("select * from t where id = " + id); }\n`;

describe('w3b: sql-injection in developer tooling is info', () => {
  it.each(['qa/audit.mjs', 'dev/probe.mjs', 'tools/check.mjs', 'qa-audit-rls.mjs', 'seed-demo.mjs', 'scripts/x.mjs', 'src/seed/run.mjs'])('%s', async (p) => {
    const f = (await scanFiles({ [p]: injReq })).filter((x) => x.rule === 'sql-injection');
    expect(f.length).toBeGreaterThan(0);
    for (const x of f) expect(x.severity).toBe('info');
  });
  it('the same code in app code is still reported above info', async () => {
    const f = (await scanFiles({ 'src/api/orders.js': injReq })).filter((x) => x.rule === 'sql-injection');
    expect(f.length).toBeGreaterThan(0);
    expect(f.some((x) => x.severity !== 'info')).toBe(true);
  });
  it('sanity: the plain fixture parses', async () => {
    await expect(scanFiles({ 'qa/a.mjs': inj })).resolves.toBeDefined();
  });
});

const mk = (rule: string, n: number, sev: Finding['severity'] = 'critical'): Finding[] =>
  Array.from({ length: n }, (_, i) => ({ id: `${rule}${i}`, rule, title: `${rule} ${i}`, severity: sev, category: 'security', source: 'static', description: 'd', recommendation: 'r', file: `f${i}.sql`, line: i + 1 }) as Finding);

describe('w3b: capping repeated criticals', () => {
  it('more than five criticals of one rule: three stay, the rest become one info note', () => {
    const f = [...mk('security-definer-rls-bypass', 8), ...mk('other', 2)];
    capRepeatedCriticals(f);
    expect(f.filter((x) => x.rule === 'security-definer-rls-bypass' && x.severity === 'critical')).toHaveLength(3);
    const note = f.filter((x) => x.rule === 'security-definer-rls-bypass' && x.severity === 'info');
    expect(note).toHaveLength(1);
    expect(note[0]!.note).toBe(true);
    expect(note[0]!.description).toContain('f7.sql');
    expect(f.filter((x) => x.rule === 'other')).toHaveLength(2);
  });
  it('five or fewer are untouched', () => {
    const f = mk('security-definer-rls-bypass', 5);
    capRepeatedCriticals(f);
    expect(f).toHaveLength(5);
  });
  it('secrets are never grouped', () => {
    const f = mk('hardcoded-secret', 9);
    capRepeatedCriticals(f);
    expect(f.filter((x) => x.severity === 'critical')).toHaveLength(9);
  });
  it('end to end: eight definer criticals in one app show three', async () => {
    let sql = 'create table public.orders (id uuid primary key, user_id uuid, email text);\nalter table public.orders enable row level security;\ncreate policy "own" on public.orders for select to authenticated using (user_id = auth.uid());\n';
    for (let i = 0; i < 8; i++) sql += `create function public.bump_${i}(p_id uuid) returns void language plpgsql security definer set search_path = public as $$ begin update public.orders set email = 'x' where id = p_id; end $$;\n`;
    const f = (await scanFiles({ 'supabase/migrations/001.sql': sql })).filter((x) => x.rule === 'security-definer-rls-bypass');
    expect(f.filter((x) => x.severity === 'critical')).toHaveLength(3);
    expect(f.filter((x) => x.severity === 'info')).toHaveLength(1);
  });
});

describe('w3b: purchase flows trusting the client', () => {
  const route = (inner: string) => `import Stripe from 'stripe';\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\nexport async function POST(req: Request) { const { credits, amount } = await req.json(); ${inner} }`;
  const sev = async (src: string) => (await scanFiles({ 'app/api/buy/route.ts': src })).filter((f) => f.rule === 'payment-amount-from-client').map((f) => f.severity);
  it('credits granted from the client in metadata -> critical', async () => {
    expect(await sev(route(`const s = await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price: 'price_fixed', quantity: 1 }], metadata: { credits: String(credits) }, success_url: 'https://x.test/ok' }); return Response.json({ url: s.url });`))).toContain('critical');
  });
  it('unit_amount from the client -> critical', async () => {
    expect(await sev(route(`const s = await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price_data: { currency: 'usd', product_data: { name: 'c' }, unit_amount: amount }, quantity: 1 }], success_url: 'https://x.test/ok' }); return Response.json({ url: s.url });`))).toContain('critical');
  });
  it('credits looked up from a server table by pack id -> nothing', async () => {
    expect(await sev(`import Stripe from 'stripe';\nconst stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);\nconst PACKS = { small: { credits: 10, price: 'price_a' } };\nexport async function POST(req: Request) { const { pack } = await req.json(); const p = PACKS[pack]; if (!p) return new Response('bad', { status: 400 }); const s = await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price: p.price, quantity: 1 }], metadata: { credits: String(p.credits) }, success_url: 'https://x.test/ok' }); return Response.json({ url: s.url }); }`)).toEqual([]);
  });
});
