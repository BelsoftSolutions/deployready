import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';
import { runSupabase } from '../src/supabase';
import { authFindings, advisorFindings, fetchHostedSnapshot, resolveHostedToken, resolveProjectRef, upgradeFindings } from '../src/supabase/advisors';
import { HOSTED_EXPLAIN } from '../src/supabase/hostedExplain';
import { HOSTED_RULES } from '../src/supabase/advisors';
import { CRITICAL_ALLOWED } from '../src/analysis/criticalTier';

const FIX = path.join(__dirname, 'fixtures', 'supabase-hosted');
const cassette = JSON.parse(fs.readFileSync(path.join(FIX, 'cassette.json'), 'utf8')) as { ref: string; responses: Record<string, { status: number; body: unknown }> };
const PROJECT = path.join(FIX, 'project');
const FAKE_TOKEN = 'sbp_' + 'f'.repeat(12) + 'faketoken';

interface Seen { methods: string[]; paths: string[]; auth: string[] }
function serve(overrides: Record<string, { status: number; body?: unknown }> = {}): Promise<{ origin: string; seen: Seen; close: () => Promise<void> }> {
  const seen: Seen = { methods: [], paths: [], auth: [] };
  const server = http.createServer((req, res) => {
    seen.methods.push(req.method ?? '');
    seen.paths.push(req.url ?? '');
    seen.auth.push(String(req.headers.authorization));
    const m = new RegExp(`^/v1/projects/${cassette.ref}/(.+)$`).exec(req.url ?? '');
    const r = m ? overrides[m[1]!] ?? cassette.responses[m[1]!] : undefined;
    if (!r) {
      res.writeHead(404);
      return res.end('{}');
    }
    res.writeHead(r.status, { 'content-type': 'application/json' });
    res.end(JSON.stringify(r.body ?? {}));
  });
  return new Promise((resolve) =>
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as { port: number }).port;
      resolve({ origin: `http://127.0.0.1:${port}`, seen, close: () => new Promise((r) => server.close(() => r())) });
    }),
  );
}

describe('hosted Supabase advisories', () => {
  it('contract: read-only GETs with the bearer token, parsed into findings (recorded cassette, local mock server)', async () => {
    const srv = await serve();
    try {
      const res = await runSupabase(PROJECT, { hosted: true, projectRef: cassette.ref }, { env: { SUPABASE_ACCESS_TOKEN: FAKE_TOKEN }, managementOrigin: srv.origin });
      expect(new Set(srv.seen.methods)).toEqual(new Set(['GET']));
      expect(srv.seen.paths.sort()).toEqual(['config/auth', 'advisors/security', 'upgrade/eligibility'].map((p) => `/v1/projects/${cassette.ref}/${p}`).sort());
      expect(new Set(srv.seen.auth)).toEqual(new Set([`Bearer ${FAKE_TOKEN}`]));
      const byRule = (r: string) => res.liveFindings.filter((f) => f.rule === r);
      expect(byRule('supabase-hosted-leaked-password-protection')).toHaveLength(1);
      expect(byRule('supabase-hosted-otp-expiry')).toHaveLength(1); // sms 60s is fine
      expect(byRule('supabase-hosted-password-policy')).toHaveLength(1);
      expect(byRule('supabase-hosted-email-confirm')).toHaveLength(1);
      expect(byRule('supabase-hosted-postgres-upgrade')).toHaveLength(1);
      const adv = byRule('supabase-hosted-advisor');
      expect(adv.map((f) => f.severity).sort()).toEqual(['info', 'warning']);
      expect(adv.find((f) => /RLS Disabled/.test(f.title))!.title).toMatch(/2 items/);
      expect(adv.find((f) => /RLS Disabled/.test(f.title))!.evidence).toMatch(/public\.orders, public\.invoices/);
      // config advisories are never critical, and no new id needs a CRITICAL_ALLOWED entry
      expect(res.liveFindings.every((f) => f.severity !== 'critical')).toBe(true);
      for (const f of res.liveFindings) expect(CRITICAL_ALLOWED[f.rule]).toBeUndefined();
      // the token is never in a finding or note
      expect(JSON.stringify([res.liveFindings, res.notes])).not.toContain(FAKE_TOKEN);
    } finally {
      await srv.close();
    }
  });

  it('values that are fine produce nothing; absent fields are not guessed', () => {
    expect(authFindings({ password_hibp_enabled: true, password_min_length: 12, mailer_otp_exp: 900, mailer_autoconfirm: false }, 't')).toEqual([]);
    expect(authFindings({}, 't')).toEqual([]);
    expect(authFindings({ mailer_otp_exp: 3600 }, 't')).toEqual([]);
    expect(authFindings({ password_min_length: 8, password_required_characters: 'abc:ABC:123' }, 't')).toEqual([]);
    expect(upgradeFindings({ eligible: false, target_upgrade_versions: [] }, 't')).toEqual([]);
    expect(upgradeFindings({ eligible: true, target_upgrade_versions: [] }, 't')).toEqual([]);
    expect(advisorFindings({ lints: [] }, 't')).toEqual([]);
    expect(advisorFindings('nonsense', 't')).toEqual([]);
  });

  it('a token that cannot read one endpoint still reports the others; a refused token stops with one info note', async () => {
    const partial = await serve({ 'advisors/security': { status: 403 } });
    try {
      const res = await runSupabase(PROJECT, { hosted: true, projectRef: cassette.ref }, { env: { SUPABASE_ACCESS_TOKEN: FAKE_TOKEN }, managementOrigin: partial.origin });
      expect(res.liveFindings.some((f) => f.rule === 'supabase-hosted-email-confirm')).toBe(true);
      expect(res.notes.join('\n')).toMatch(/advisors\/security: the token cannot read it/);
    } finally {
      await partial.close();
    }
    const refused = await serve({ 'config/auth': { status: 401 } });
    try {
      const res = await runSupabase(PROJECT, { hosted: true, projectRef: cassette.ref }, { env: { SUPABASE_ACCESS_TOKEN: FAKE_TOKEN }, managementOrigin: refused.origin });
      const notes = res.liveFindings.filter((f) => f.rule === 'supabase-hosted-skipped');
      expect(notes).toHaveLength(1);
      expect(notes[0]!.severity).toBe('info');
      expect(notes[0]!.note).toBe(true);
      expect(JSON.stringify([res.liveFindings, res.notes])).not.toContain(FAKE_TOKEN);
    } finally {
      await refused.close();
    }
  });

  it('no token, offline or no project ref: one info note "hosted checks skipped" and no request', async () => {
    const srv = await serve();
    try {
      for (const [opts, env] of [
        [{ hosted: true, projectRef: cassette.ref }, {}],
        [{ hosted: true, projectRef: cassette.ref, offline: true }, { SUPABASE_ACCESS_TOKEN: FAKE_TOKEN }],
        [{ hosted: true }, { SUPABASE_ACCESS_TOKEN: FAKE_TOKEN }],
      ] as const) {
        const res = await runSupabase(PROJECT, { ...opts }, { env: { ...env }, managementOrigin: srv.origin });
        const n = res.liveFindings.filter((f) => f.rule === 'supabase-hosted-skipped');
        expect(n).toHaveLength(1);
        expect(n[0]!.description).toMatch(/Hosted Supabase checks skipped/);
        expect(res.liveFindings.filter((f) => f.rule.startsWith('supabase-hosted-') && f.rule !== 'supabase-hosted-skipped')).toEqual([]);
      }
      expect(srv.seen.paths).toEqual([]);
      // not opted in: nothing at all, not even a note
      const quiet = await runSupabase(PROJECT, {}, { env: { SUPABASE_ACCESS_TOKEN: FAKE_TOKEN }, managementOrigin: srv.origin });
      expect(quiet.liveFindings.filter((f) => f.rule.startsWith('supabase-hosted-'))).toEqual([]);
      expect(srv.seen.paths).toEqual([]);
    } finally {
      await srv.close();
    }
  });

  it('--supabase-token-env reads the named variable; a token pasted as the name is refused', () => {
    expect(resolveHostedToken({ MY_SB: FAKE_TOKEN }, { tokenEnv: 'MY_SB' }).token).toBe(FAKE_TOKEN);
    expect(resolveHostedToken({ SUPABASE_ACCESS_TOKEN: 'x' }, { tokenEnv: 'MY_SB' }).token).toBeUndefined();
    const bad = resolveHostedToken({}, { tokenEnv: FAKE_TOKEN + '-nope' });
    expect(bad.token).toBeUndefined();
    expect(bad.error).not.toContain(FAKE_TOKEN);
  });

  it('project ref: --project-ref, a real-looking config.toml project_id, a .env URL host; a folder-name project_id is ignored', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-ref-'));
    try {
      fs.mkdirSync(path.join(tmp, 'supabase'));
      fs.writeFileSync(path.join(tmp, 'supabase', 'config.toml'), 'project_id = "my-app"\n');
      expect(await resolveProjectRef(tmp, undefined, undefined, undefined)).toBeUndefined();
      expect(await resolveProjectRef(tmp, 'zzzzzzzzzzzzzzzzzzzz', undefined, undefined)).toBe('zzzzzzzzzzzzzzzzzzzz');
      fs.writeFileSync(path.join(tmp, '.env'), 'VITE_SUPABASE_URL=https://qwertyuiopasdfghjklz.supabase.co\n');
      expect(await resolveProjectRef(tmp, undefined, undefined, undefined)).toBe('qwertyuiopasdfghjklz');
      fs.writeFileSync(path.join(tmp, 'supabase', 'config.toml'), 'project_id = "abcdefghijklmnopqrst"\n');
      expect(await resolveProjectRef(tmp, undefined, undefined, undefined)).toBe('abcdefghijklmnopqrst');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('fetchHostedSnapshot works against the mock origin directly', async () => {
    const srv = await serve();
    try {
      const snap = await fetchHostedSnapshot(cassette.ref, FAKE_TOKEN, { origin: srv.origin });
      expect(snap.auth?.password_min_length).toBe(6);
      expect(snap.unavailable).toEqual([]);
    } finally {
      await srv.close();
    }
  });

  it('every hosted rule has a plain-English template (ready to spread into the explain registry)', () => {
    expect(Object.keys(HOSTED_EXPLAIN).sort()).toEqual([...HOSTED_RULES].sort());
    for (const t of Object.values(HOSTED_EXPLAIN)) expect(t.what.length).toBeLessThanOrEqual(280);
  });
});
