import { scanFiles, byRule } from './w2-helpers';

const sevOf = async (files: Record<string, string>): Promise<string[]> => byRule(await scanFiles(files), 'rls-not-enabled').map((f) => `${f.file}:${f.severity}`);

const DUMP = `--
-- PostgreSQL database dump
--

SET statement_timeout = 0;
SET search_path = public;

CREATE TABLE public.email_subscribers (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    email text NOT NULL,
    created_at timestamp with time zone DEFAULT now()
);

CREATE TABLE public.orders (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    total_cents integer
);

ALTER TABLE public.orders OWNER TO postgres;
`;

describe('w3i rls-not-enabled: schema dumps without RLS statements', () => {
  it('a pg_dump file with no RLS statements is a note, not critical', async () => {
    const r = await sevOf({ 'supabase/current-schema.sql': DUMP, 'supabase/config.toml': '[api]\n' });
    expect(r.length).toBeGreaterThan(0);
    expect(r.every((x) => x.endsWith(':info'))).toBe(true);
  });
  it('named dump / structure files are notes too', async () => {
    for (const f of ['supabase/dump.sql', 'db/structure.sql']) {
      const r = await sevOf({ [f]: DUMP.replace('PostgreSQL database dump', 'schema'), 'supabase/config.toml': '[api]\n' });
      expect(r.every((x) => x.endsWith(':info'))).toBe(true);
    }
  });
  it('a dump alongside migrations that enable RLS does not report the dump copy of those tables', async () => {
    const r = await sevOf({
      'supabase/current-schema.sql': DUMP,
      'supabase/migrations/20240101_orders.sql': 'create table public.orders (id uuid primary key, user_id uuid, total_cents integer);\nalter table public.orders enable row level security;\ncreate policy "own" on public.orders for all using (auth.uid() = user_id);\ncreate table public.email_subscribers (id uuid primary key, email text);\nalter table public.email_subscribers enable row level security;\n',
    });
    expect(r.filter((x) => x.endsWith(':critical'))).toEqual([]);
  });
  it('a dump that does contain RLS statements keeps reporting the tables it leaves open', async () => {
    const src = DUMP + 'ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;\n';
    const r = await sevOf({ 'supabase/current-schema.sql': src, 'supabase/config.toml': '[api]\n' });
    expect(r.some((x) => x.startsWith('supabase/current-schema.sql:') && !x.endsWith(':info'))).toBe(true);
  });
  it('a hand-written migration or schema.sql with no RLS stays reported', async () => {
    const sql = 'create table public.invoices (id uuid primary key, user_id uuid, amount_cents integer, customer_email text);\n';
    expect((await sevOf({ 'supabase/migrations/20240101_invoices.sql': sql, 'supabase/config.toml': '[api]\n' })).some((x) => !x.endsWith(':info'))).toBe(true);
    expect((await sevOf({ 'supabase/schema.sql': sql, 'supabase/config.toml': '[api]\n' })).some((x) => !x.endsWith(':info'))).toBe(true);
  });
});
