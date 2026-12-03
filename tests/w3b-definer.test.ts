import { scanFiles } from './w2-helpers';

const TABLES =
  'create table public.stock_items (id uuid primary key, user_id uuid, qty int, cost numeric);\nalter table public.stock_items enable row level security;\ncreate policy "own" on public.stock_items for select to authenticated using (user_id = auth.uid());\n' +
  'create table public.orders (id uuid primary key, user_id uuid, email text, phone text, status text, total int);\nalter table public.orders enable row level security;\ncreate policy "own" on public.orders for select to authenticated using (user_id = auth.uid());\n';
const fn = (name: string, body: string, args = 'p_id uuid'): string =>
  `create or replace function public.${name}(${args}) returns void language plpgsql security definer set search_path = public as $$ begin ${body} end $$;\n`;
const M = (n: string): string => `supabase/migrations/${n}.sql`;
const sevs = async (files: Record<string, string>, rule = 'security-definer-rls-bypass') => (await scanFiles(files)).filter((f) => f.rule === rule).map((f) => f.severity);

describe('w3b: security definer functions guarded in the body are not critical', () => {
  it('assert helper with a leading underscore, in the same or another file', async () => {
    const helper = `create function public._assert_staff() returns void language plpgsql security definer set search_path = public as $$ begin if not exists (select 1 from public.staff where user_id = auth.uid()) then raise exception 'denied'; end if; end $$;\n`;
    expect(await sevs({ [M('001')]: TABLES + helper + fn('adjust_stock', `perform public._assert_staff(); update public.stock_items set qty = qty - 1 where id = p_id;`) })).toEqual([]);
    expect(await sevs({ [M('001')]: TABLES + fn('adjust_stock', `perform _assert_staff(); update public.stock_items set qty = qty - 1 where id = p_id;`), [M('002')]: helper })).toEqual([]);
  });
  it('underscore-prefixed staff context helper', async () => {
    expect(await sevs({ [M('001')]: TABLES + fn('notify_out', `select * into v from public._current_staff_ctx(); update public.orders set status = 'x' where id = p_id;`) })).toEqual([]);
  });
  it('an *_owner_allowed gate that raises', async () => {
    expect(await sevs({ [M('001')]: TABLES + fn('lineage_set', `if not public.lineage_owner_allowed(p_user_id) then raise exception 'no'; end if; update public.orders set status = 'x' where user_id = p_user_id;`, 'p_user_id uuid') })).toEqual([]);
  });
  it('unguarded writes still critical', async () => {
    expect(await sevs({ [M('001')]: TABLES + fn('bump_stock', `update public.stock_items set qty = qty + 1 where id = p_id;`) })).toEqual(['critical']);
  });
});

describe('w3b: security definer behind REVOKE / GRANT anywhere in the repo', () => {
  const base = TABLES + fn('bump_stock', `update public.stock_items set qty = qty + 1 where id = p_id;`);
  it('revoked from public/anon and granted to authenticated in a later file -> warning', async () => {
    expect(await sevs({ [M('001')]: base, [M('002')]: 'revoke execute on function public.bump_stock(uuid) from public, anon;\ngrant execute on function public.bump_stock(uuid) to authenticated;\n' })).toEqual(['warning']);
  });
  it('granted to service_role only -> nothing', async () => {
    expect(await sevs({ [M('001')]: base, [M('002')]: 'revoke all on function public.bump_stock(uuid) from public, anon, authenticated;\ngrant execute on function public.bump_stock(uuid) to service_role;\n' })).toEqual([]);
  });
  it('anon can still execute -> critical', async () => {
    expect(await sevs({ [M('001')]: base, [M('002')]: 'grant execute on function public.bump_stock(uuid) to anon;\n' })).toEqual(['critical']);
  });
});

describe('w3b: lookups that need several pieces of knowledge', () => {
  it('order reference AND phone -> warning', async () => {
    const f = `create function public.track_order(p_ref text, p_phone text) returns setof public.orders language sql security definer set search_path = public as $$ select * from public.orders where id::text = p_ref and phone = p_phone $$;\n`;
    expect(await sevs({ [M('001')]: TABLES + f })).toEqual(['warning']);
  });
  it('a lookup by a single id stays critical', async () => {
    const f = `create function public.get_order(p_ref text) returns setof public.orders language sql security definer set search_path = public as $$ select * from public.orders where id::text = p_ref $$;\n`;
    expect(await sevs({ [M('001')]: TABLES + f })).toEqual(['critical']);
  });
});

describe('w3b: anon-callable payment marking RPCs', () => {
  const PAY = 'create table public.orders (id uuid primary key, user_id uuid, status text);\nalter table public.orders enable row level security;\ncreate policy "own" on public.orders for select to authenticated using (user_id = auth.uid());\n';
  it('mark_order_paid callable by anon -> critical', async () => {
    expect(await sevs({ [M('001')]: PAY + fn('mark_order_paid', `update public.orders set status = 'paid' where id = p_id;`) }, 'payment-marking-rpc-open')).toEqual(['critical']);
  });
  it('authenticated-only -> warning', async () => {
    expect(await sevs({ [M('001')]: PAY + fn('mark_order_paid', `update public.orders set status = 'paid' where id = p_id;`), [M('002')]: 'revoke execute on function public.mark_order_paid(uuid) from public, anon;\n' }, 'payment-marking-rpc-open')).toEqual(['warning']);
  });
  it('a signature / secret argument checked in the body -> not reported', async () => {
    expect(await sevs({ [M('001')]: PAY + fn('mark_order_paid', `if p_secret <> 'x' then raise exception 'no'; end if; update public.orders set status = 'paid' where id = p_id;`, 'p_id uuid, p_secret text') }, 'payment-marking-rpc-open')).toEqual([]);
  });
  it('an admin check in the body -> not reported', async () => {
    expect(await sevs({ [M('001')]: PAY + fn('mark_order_paid', `if not public.is_admin() then raise exception 'no'; end if; update public.orders set status = 'paid' where id = p_id;`) }, 'payment-marking-rpc-open')).toEqual([]);
  });
});

describe('w3b: self-updatable privileged columns and fake block-anon policies', () => {
  const prof = (cols: string, policy: string, extra = '') => `create table public.profiles (id uuid primary key, display_name text, ${cols});\nalter table public.profiles enable row level security;\n${policy}${extra}`;
  const own = 'create policy "update own" on public.profiles for update to authenticated using (auth.uid() = id);\n';
  it('credits editable by the owner -> critical', async () => {
    expect(await sevs({ [M('001')]: prof('credits int default 0', own) }, 'rls-self-update-privileged-column')).toEqual(['critical']);
  });
  it('plan editable by the owner -> warning', async () => {
    expect(await sevs({ [M('001')]: prof("plan text default 'free'", own) }, 'rls-self-update-privileged-column')).toEqual(['warning']);
  });
  it('a WITH CHECK that pins the column -> nothing', async () => {
    const pinned = 'create policy "update own" on public.profiles for update to authenticated using (auth.uid() = id) with check (auth.uid() = id and credits = (select p.credits from public.profiles p where p.id = auth.uid()));\n';
    expect(await sevs({ [M('001')]: prof('credits int default 0', pinned) }, 'rls-self-update-privileged-column')).toEqual([]);
  });
  it('column-level update grant -> nothing', async () => {
    const g = 'revoke update on public.profiles from authenticated;\ngrant update (display_name) on public.profiles to authenticated;\n';
    expect(await sevs({ [M('001')]: prof('credits int default 0', own, g) }, 'rls-self-update-privileged-column')).toEqual([]);
  });
  it('a BEFORE UPDATE trigger on the table -> nothing', async () => {
    const trg = 'create function public.guard() returns trigger language plpgsql as $$ begin return new; end $$;\ncreate trigger g before update on public.profiles for each row execute function public.guard();\n';
    expect(await sevs({ [M('001')]: prof('credits int default 0', own, trg) }, 'rls-self-update-privileged-column')).toEqual([]);
  });
  it('no privileged column -> nothing', async () => {
    expect(await sevs({ [M('001')]: prof('bio text', own) }, 'rls-self-update-privileged-column')).toEqual([]);
  });
  it('a permissive "Block anonymous access" policy for authenticated is reported (permissive policies only add access)', async () => {
    const pol = `create policy "Block anonymous access" on public.profiles for select to authenticated using (auth.uid() is not null);\n`;
    expect(await sevs({ [M('001')]: prof('bio text, email text', pol) }, 'rls-permissive-policy')).toEqual(['warning']);
    const pol2 = `create policy "Block anonymous access" on public.profiles for select to authenticated using (auth.role() = 'authenticated');\n`;
    expect(await sevs({ [M('001')]: prof('bio text, email text', pol2) }, 'rls-permissive-policy')).toEqual(['warning']);
  });
  it('a restrictive block policy or an owner-scoped one is not reported', async () => {
    const r = `create policy "Block anonymous access" on public.profiles as restrictive for select to anon using (false);\n`;
    const o = `create policy "Block anonymous access" on public.profiles for select to authenticated using (auth.uid() = id);\n`;
    expect(await sevs({ [M('001')]: prof('bio text', r) }, 'rls-permissive-policy')).toEqual([]);
    expect(await sevs({ [M('001')]: prof('bio text', o) }, 'rls-permissive-policy')).toEqual([]);
  });
  it('an OR true in the owner check is not treated as a self-update finding', async () => {
    const pol = 'create policy "p" on public.profiles for update to authenticated using (auth.uid() = id or true);\n';
    expect(await sevs({ [M('001')]: prof('credits int default 0', pol) }, 'rls-self-update-privileged-column')).toEqual([]);
  });
});

describe('w3b: self-update rule only for account-like tables', () => {
  it('a role / tier column on a messages or alerts table is data, not a privilege', async () => {
    const own = 'create policy "update own" on public.chat_messages for update to authenticated using (auth.uid() = user_id);\n';
    const t = 'create table public.chat_messages (id uuid primary key, user_id uuid, role text, body text);\nalter table public.chat_messages enable row level security;\n' + own;
    expect(await sevs({ 'supabase/migrations/001.sql': t }, 'rls-self-update-privileged-column')).toEqual([]);
  });
});
