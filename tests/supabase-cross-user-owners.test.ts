/**
 * 0.8.2 two-user Supabase test: configurable owner columns, one foreign-key hop,
 * and the false-safe fix — a table the test could not cover is reported as
 * untested, never folded into "passed" (the chatsage pilot: user_auth_id /
 * chatbot_internal_id tables leaked while coverage said passed).
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { runSupabase, supabaseCoverage } from '../src/supabase';
import { crossUserState, parseOpenApi, resolveOwnerPath } from '../src/supabase/live';
import { supabaseCheck } from '../src/mcp/supabase';
import { parseRlsConfig } from '../src/analysis/postgres/config';
import { ANON, json, makeJwt, mockTransport, type Sent } from './helpers/supabaseMock';

const LOCAL = 'http://127.0.0.1:54321';
const USER_A = makeJwt({ sub: 'user-a-id', role: 'authenticated' });
const USER_B = makeJwt({ sub: 'user-b-id', role: 'authenticated' });
const env = {
  SUPABASE_URL: LOCAL,
  SUPABASE_ANON_KEY: ANON,
  SUPABASE_TEST_USER_A_EMAIL: 'a@test.dev',
  SUPABASE_TEST_USER_A_PASSWORD: 'pw-a-123456',
  SUPABASE_TEST_USER_B_EMAIL: 'b@test.dev',
  SUPABASE_TEST_USER_B_PASSWORD: 'pw-b-123456',
};

/** PostgREST OpenAPI with foreign-key notes in the column descriptions. */
function openApiFk(tables: Record<string, Record<string, string | undefined>>): string {
  const paths: Record<string, unknown> = { '/': {} };
  const definitions: Record<string, unknown> = {};
  for (const [t, cols] of Object.entries(tables)) {
    paths[`/${t}`] = {};
    definitions[t] = {
      properties: Object.fromEntries(
        Object.entries(cols).map(([c, fk]) => [c, { type: 'string', ...(fk ? { description: `Note:\nThis is a Foreign Key to \`${fk}\`.<fk table='${fk.split('.')[0]}' column='${fk.split('.')[1]}'/>` } : {}) }]),
      ),
    };
  }
  return JSON.stringify({ swagger: '2.0', paths, definitions });
}

/** chatsage-shaped schema: owner columns user_auth_id / auth_id, chat_logs owned through chatbots. */
const SCHEMA = {
  chatbots: { internal_id: undefined, user_auth_id: undefined, name: undefined },
  urls: { id: undefined, user_auth_id: undefined, url: undefined },
  members: { id: undefined, auth_id: undefined },
  chat_logs: { id: undefined, chatbot_internal_id: 'chatbots.internal_id', body: undefined },
  countries: { code: undefined, name: undefined },
};

const bearer = (r: Sent) => r.headers.Authorization;

/** Owner-scoped counts. `leaky` tables return B's rows to A too; `empty` tables have no rows for B. */
function chatsage(opts: { leaky?: string[]; empty?: string[] } = {}) {
  return mockTransport((r) => {
    const u = new URL(r.url);
    const p = u.pathname;
    if (p === '/rest/v1/' && r.method === 'GET') return { status: 200, bodyText: openApiFk(SCHEMA) };
    if (p === '/auth/v1/settings') return json(200, { disable_signup: true });
    if (p === '/auth/v1/token' && r.method === 'POST') {
      const email = (r.body as { email: string }).email;
      if (email === 'a@test.dev') return json(200, { access_token: USER_A, user: { id: 'user-a-id' } });
      if (email === 'b@test.dev') return json(200, { access_token: USER_B, user: { id: 'user-b-id' } });
      return json(400, {});
    }
    const t = /^\/rest\/v1\/([^/]+)$/.exec(p)?.[1];
    // User B reading the keys of its own chatbots (to follow chat_logs.chatbot_internal_id).
    if (r.method === 'GET' && t === 'chatbots' && u.searchParams.get('select') === 'internal_id' && u.searchParams.get('user_auth_id') === 'eq.user-b-id') {
      return json(200, bearer(r) === `Bearer ${USER_B}` && !opts.empty?.includes('chatbots') ? [{ internal_id: 'bot-b-1' }] : []);
    }
    if (r.method === 'HEAD' && t) {
      const ownerB = [...u.searchParams.entries()].some(([k, v]) => (v === 'eq.user-b-id' || v === 'in.(bot-b-1)') && k !== 'select');
      if (!ownerB) return { status: 200, headers: { 'content-range': '*/0' } };
      if (opts.empty?.includes(t)) return { status: 200, headers: { 'content-range': '*/0' } };
      if (bearer(r) === `Bearer ${USER_B}`) return { status: 200, headers: { 'content-range': '0-0/2' } };
      if (bearer(r) === `Bearer ${USER_A}`) return { status: 200, headers: { 'content-range': opts.leaky?.includes(t) ? '0-0/2' : '*/0' } };
    }
    return undefined;
  });
}

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-sb-owner-'));
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));
const writeCfg = (cfg: unknown) => fs.writeFileSync(path.join(dir, '.deployready.json'), JSON.stringify(cfg));

describe('owner resolution', () => {
  const schema = parseOpenApi(openApiFk(SCHEMA))!;

  it('recognises user_auth_id / auth_id and follows one foreign key', () => {
    expect(resolveOwnerPath('urls', schema.columns, schema.fks!)).toEqual({ kind: 'column', column: 'user_auth_id' });
    expect(resolveOwnerPath('members', schema.columns, schema.fks!)).toEqual({ kind: 'column', column: 'auth_id' });
    expect(resolveOwnerPath('chat_logs', schema.columns, schema.fks!)).toEqual({ kind: 'fk', column: 'chatbot_internal_id', parent: 'chatbots', parentColumn: 'internal_id', ownerColumn: 'user_auth_id' });
    expect(resolveOwnerPath('countries', schema.columns, schema.fks!).kind).toBe('none');
  });

  it('honours configured owners, "none", and publicTables', () => {
    const cfg = parseRlsConfig({ publicTables: ['countries'], supabase: { ownerColumns: ['bot_owner'], tableOwners: { members: 'none', urls: 'url', chat_logs: 'chatbot_internal_id -> chatbots.user_auth_id' } } });
    const owner = { ownerColumns: cfg.ownerColumns!, tableOwners: cfg.tableOwners!, publicTables: cfg.publicTables! };
    expect(resolveOwnerPath('members', schema.columns, schema.fks!, owner).kind).toBe('excluded');
    expect(resolveOwnerPath('countries', schema.columns, schema.fks!, owner).kind).toBe('excluded');
    expect(resolveOwnerPath('urls', schema.columns, schema.fks!, owner)).toEqual({ kind: 'column', column: 'url' });
    expect(resolveOwnerPath('chat_logs', schema.columns, schema.fks!, owner)).toMatchObject({ kind: 'fk', parent: 'chatbots', ownerColumn: 'user_auth_id' });
    expect(resolveOwnerPath('t', { t: ['bot_owner', 'user_id'] }, {}, owner)).toEqual({ kind: 'column', column: 'bot_owner' });
  });
});

describe('two-user test on a chatsage-shaped project', () => {
  it('finds the leaks behind user_auth_id and the chatbot foreign key (0.8.1 missed both)', async () => {
    const m = chatsage({ leaky: ['urls', 'chat_logs'] });
    const res = await runSupabase(dir, { live: true, crossUser: true, delayMs: 0 }, { env, transport: m.transport });
    const leaks = res.liveFindings.filter((f) => f.rule === 'supabase-cross-user-read').map((f) => f.title);
    expect(leaks.sort()).toEqual(['User A can read user B\'s rows in "chat_logs"', 'User A can read user B\'s rows in "urls"']);
    const fk = res.liveFindings.find((f) => f.title.includes('chat_logs'))!;
    expect(fk.evidence).toBe('signed in as A: 2 row(s) where chatbot_internal_id -> chatbots.user_auth_id = B');
    // Still read-only HEAD + count, also through the embed.
    const chatReq = m.sent.filter((s) => s.method === 'HEAD' && s.url.includes('/rest/v1/chat_logs') && decodeURIComponent(s.url).includes('bot-b-1'));
    expect(chatReq.length).toBe(2);
    expect(decodeURIComponent(chatReq[0]!.url)).toContain('chatbot_internal_id=in.(bot-b-1)');
    // Read-only: the only GET on a table is user B reading the keys of its own chatbots.
    const gets = m.sent.filter((s) => /\/rest\/v1\/[^/]+/.test(new URL(s.url).pathname) && s.method !== 'HEAD');
    expect(gets.length).toBeGreaterThan(0);
    expect(gets.every((s) => s.method === 'GET' && new URL(s.url).searchParams.get('select') === 'internal_id' && bearer(s) === `Bearer ${USER_B}`)).toBe(true);
    expect(m.sent.every((s) => !['POST', 'PATCH', 'PUT', 'DELETE'].includes(s.method) || s.url.includes('/auth/v1/token'))).toBe(true);
    const cov = supabaseCoverage(res, true);
    expect(cov.live.state).toBe('failed');
    expect(cov.live.reason).toMatch(/countries/);
  });

  it('FALSE-SAFE FIX: a clean run that skipped a table is "untested", not "passed"', async () => {
    const res = await runSupabase(dir, { live: true, crossUser: true, delayMs: 0 }, { env, transport: chatsage().transport });
    expect(res.liveFindings.filter((f) => f.rule === 'supabase-cross-user-read')).toEqual([]);
    expect(res.crossUser!.tested.sort()).toEqual(['chat_logs', 'chatbots', 'members', 'urls']);
    expect(res.crossUser!.skipped.map((s) => s.table)).toEqual(['countries']);
    const cov = supabaseCoverage(res, true);
    expect(cov.live.state).toBe('untested');
    expect(cov.live.reason).toMatch(/1 NOT tested: countries \(no owner column recognised/);
    expect(res.notes.join('\n')).toMatch(/NOT tested \(untested, not passed\)/);
    expect(crossUserState(res.crossUser)).toBe('untested');
  });

  it('names every skipped table or says how many more: none is dropped from the coverage line (trainer had 16)', () => {
    const skipped = Array.from({ length: 11 }, (_, i) => ({ table: `t${i}`, reason: 'no owner column recognised' }));
    const base = { staticFindings: [], liveFindings: [], notes: [], detected: true, liveRan: true, crossUserRequested: true } as unknown as Parameters<typeof supabaseCoverage>[0];
    const failed = supabaseCoverage({ ...base, crossUser: { tested: ['a'], leaked: ['a'], skipped, excluded: [] } } as typeof base, true);
    expect(failed.live.state).toBe('failed');
    expect(failed.live.reason).toMatch(/11 table\(s\) NOT tested: t0 .*t7 \(no owner column recognised\); … \+3 more/);
    const clean = supabaseCoverage({ ...base, crossUser: { tested: ['a'], leaked: [], skipped, excluded: [] } } as typeof base, true);
    expect(clean.live.state).toBe('untested');
    expect(clean.live.reason).toMatch(/11 NOT tested: .*… \+3 more/);
  });

  it('declaring the lookup table not user-owned lets a complete clean run pass', async () => {
    writeCfg({ supabase: { tableOwners: { countries: 'none' } } });
    const res = await runSupabase(dir, { live: true, crossUser: true, delayMs: 0 }, { env, transport: chatsage().transport });
    const cov = supabaseCoverage(res, true);
    expect(cov.live.state).toBe('passed');
    expect(cov.live.reason).toMatch(/covered 4 table\(s\).*1 excluded by config/);
  });

  it('the foreign-key hop with no parent rows for B is untested, never passed', async () => {
    writeCfg({ supabase: { tableOwners: { countries: 'none' } } });
    const res = await runSupabase(dir, { live: true, crossUser: true, delayMs: 0 }, { env, transport: chatsage({ empty: ['chatbots'] }).transport });
    expect(res.crossUser!.skipped.map((x) => x.table).sort()).toEqual(['chat_logs', 'chatbots']);
    expect(res.crossUser!.skipped.find((x) => x.table === 'chat_logs')!.reason).toMatch(/owns no chatbots rows/);
    expect(supabaseCoverage(res, true).live.state).toBe('untested');
  });

  it('a table where user B owns no rows is untested (nothing to look for), not passed', async () => {
    writeCfg({ supabase: { tableOwners: { countries: 'none' } } });
    const res = await runSupabase(dir, { live: true, crossUser: true, delayMs: 0 }, { env, transport: chatsage({ empty: ['urls'] }).transport });
    expect(res.crossUser!.skipped).toEqual([{ table: 'urls', reason: expect.stringMatching(/user B owns no rows here/) }]);
    expect(supabaseCoverage(res, true).live.state).toBe('untested');
  });

  it('missing test users or a failed sign-in leave the area untested', async () => {
    const { SUPABASE_TEST_USER_B_EMAIL: _b, ...noB } = env;
    const res = await runSupabase(dir, { live: true, crossUser: true, delayMs: 0 }, { env: noB, transport: chatsage().transport });
    expect(supabaseCoverage(res, true).live.state).toBe('untested');
    expect(supabaseCoverage(res, true).live.reason).toMatch(/two-user test did NOT run/);
    const bad = await runSupabase(dir, { live: true, crossUser: true, delayMs: 0 }, { env: { ...env, SUPABASE_TEST_USER_A_EMAIL: 'nobody@test.dev' }, transport: chatsage().transport });
    expect(supabaseCoverage(bad, true).live.reason).toMatch(/could not sign in test user A/);
  });

  it('without --supabase-cross-user the anon-only run still passes as before', async () => {
    const res = await runSupabase(dir, { live: true, delayMs: 0 }, { env, transport: chatsage().transport });
    expect(supabaseCoverage(res, true).live.state).toBe('passed');
  });

  it('the MCP supabase_check result carries the honest cross-user state', async () => {
    const r = await supabaseCheck(dir, { live: true, crossUser: true }, { env, transport: chatsage().transport });
    expect(r.crossUser).toMatchObject({ state: 'untested', notTested: [{ table: 'countries' }] });
    const out = JSON.stringify(r);
    for (const s of [USER_A, USER_B, 'pw-a-123456']) expect(out).not.toContain(s);
  });
});
