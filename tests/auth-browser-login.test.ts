/**
 * 0.8.2 browser-login work: the optional Playwright runtime (lazy install,
 * never silent in CI), Supabase test-user sessions (no form, no browser), the
 * scan-time "supabase" session provider, and the magic-link flow.
 */
import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';
import { findPlaywright, INSTALL_HINT, loadPlaywright, resolveInstallMode, runtimeDir } from '../src/auth/playwrightRuntime';
import { buildSupabaseSessionState, signInSupabaseUser, ssrCookieValues, supabaseLogin, supabaseStorageKey, SSR_CHUNK } from '../src/auth/supabaseSession';
import { extractHeaders, loadSession } from '../src/auth/session';
import { holdsCredential, magicLinkLogin, recordSession } from '../src/auth/browser';
import { parseIdentityConfigs, resolveIdentities } from '../src/active/identities';

function jwt(payload: object): string {
  const b = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${b({ alg: 'HS256' })}.${b(payload)}.c2lnbmF0dXJlLXNpZw`;
}
const tmp = (p: string) => fs.mkdtempSync(path.join(os.tmpdir(), p));
const noRequire = (): never => {
  throw new Error('Cannot find module');
};

describe('optional Playwright runtime', () => {
  it('resolves the install mode from the flag, then DEPLOYREADY_INSTALL_BROWSER', () => {
    expect(resolveInstallMode(true, {})).toBe('auto');
    expect(resolveInstallMode(false, {})).toBe('prompt');
    expect(resolveInstallMode(undefined, { DEPLOYREADY_INSTALL_BROWSER: '1' })).toBe('auto');
    expect(resolveInstallMode(undefined, { DEPLOYREADY_INSTALL_BROWSER: 'no' })).toBe('never');
  });

  it('never installs in a non-interactive run without --install-browser, and says how', async () => {
    const env = { DEPLOYREADY_RUNTIME_DIR: tmp('dr-rt-') };
    const run = jest.fn(() => 0);
    const confirm = jest.fn(async () => true);
    await expect(loadPlaywright('prompt', { requireFn: noRequire, run, confirm, isTTY: false, env })).rejects.toThrow(INSTALL_HINT);
    await expect(loadPlaywright('never', { requireFn: noRequire, run, confirm, isTTY: true, env })).rejects.toThrow(/--install-browser/);
    expect(run).not.toHaveBeenCalled();
    expect(confirm).not.toHaveBeenCalled();
  });

  it('asks when interactive and respects a no', async () => {
    const env = { DEPLOYREADY_RUNTIME_DIR: tmp('dr-rt-') };
    const run = jest.fn(() => 0);
    await expect(loadPlaywright('prompt', { requireFn: noRequire, run, confirm: async () => false, isTTY: true, env })).rejects.toThrow(INSTALL_HINT);
    expect(run).not.toHaveBeenCalled();
  });

  it('--install-browser installs into the runtime folder (not the project), then loads from there', async () => {
    const dir = tmp('dr-rt-');
    const env = { DEPLOYREADY_RUNTIME_DIR: dir };
    const calls: { cmd: string; args: string[]; cwd: string }[] = [];
    const run = (cmd: string, args: string[], o: { cwd: string }) => {
      calls.push({ cmd, args, cwd: o.cwd });
      if (cmd === 'npm') {
        // Simulate the npm install: a stub module in the runtime folder.
        const mod = path.join(dir, 'node_modules', 'playwright');
        fs.mkdirSync(mod, { recursive: true });
        fs.writeFileSync(path.join(mod, 'package.json'), JSON.stringify({ name: 'playwright', main: 'index.js' }));
        fs.writeFileSync(path.join(mod, 'index.js'), 'module.exports = { stub: true, chromium: {} };');
        fs.writeFileSync(path.join(mod, 'cli.js'), '');
      }
      return 0;
    };
    const pw = (await loadPlaywright('auto', { requireFn: noRequire, run, isTTY: false, env })) as { stub: boolean };
    expect(pw.stub).toBe(true);
    expect(runtimeDir(env)).toBe(path.resolve(dir));
    expect(calls[0]!.cmd).toBe('npm');
    expect(calls[0]!.args).toEqual(expect.arrayContaining(['install', expect.stringMatching(/^playwright@/)]));
    expect(calls.every((c) => c.cwd === dir)).toBe(true);
    expect(calls[1]!.cmd).toBe(process.execPath);
    expect(calls[1]!.args.slice(-2)).toEqual(['install', 'chromium']);
    // A second load finds it without installing again.
    expect(findPlaywright({ requireFn: noRequire, env })).toBeTruthy();
  });

  it('a failed install is reported, not swallowed', async () => {
    const env = { DEPLOYREADY_RUNTIME_DIR: tmp('dr-rt-') };
    await expect(loadPlaywright('auto', { requireFn: noRequire, run: () => 1, isTTY: false, env })).rejects.toThrow(/npm exit 1/);
  });

  it('the static scan path never needs Playwright (the base package does not depend on it)', () => {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const pkg = require('../package.json') as { dependencies: Record<string, string>; peerDependenciesMeta?: Record<string, { optional?: boolean }> };
    expect(pkg.dependencies.playwright).toBeUndefined();
    expect(pkg.peerDependenciesMeta?.playwright?.optional).toBe(true);
  });

  it('auth record on a headless machine explains the headless alternatives', async () => {
    const saved = { DISPLAY: process.env.DISPLAY, WAYLAND_DISPLAY: process.env.WAYLAND_DISPLAY };
    delete process.env.DISPLAY;
    delete process.env.WAYLAND_DISPLAY;
    try {
      if (process.platform !== 'linux') return;
      await expect(recordSession({ root: tmp('dr-rec-'), name: 'x', url: 'http://127.0.0.1:3000' })).rejects.toThrow(/auth magic-link.*auth supabase/);
    } finally {
      if (saved.DISPLAY !== undefined) process.env.DISPLAY = saved.DISPLAY;
      if (saved.WAYLAND_DISPLAY !== undefined) process.env.WAYLAND_DISPLAY = saved.WAYLAND_DISPLAY;
    }
  });
});

// ---------------------------------------------------------------------------

const ACCESS = jwt({ sub: 'user-alice-uuid', role: 'authenticated', exp: Math.floor(Date.now() / 1000) + 3600 });

/** A loopback Supabase Auth stand-in: password grant for one test user. */
async function fakeSupabaseAuth(): Promise<{ url: string; close: () => Promise<void>; bodies: unknown[] }> {
  const bodies: unknown[] = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => {
      const body = raw ? (JSON.parse(raw) as { email?: string; password?: string }) : {};
      bodies.push(body);
      res.setHeader('Content-Type', 'application/json');
      if (req.url === '/auth/v1/token?grant_type=password' && req.headers.apikey === 'anon-key-123' && body.email === 'alice@test.local' && body.password === 'pw-alice-secret') {
        res.end(JSON.stringify({ access_token: ACCESS, refresh_token: 'refresh-abc', token_type: 'bearer', expires_in: 3600, user: { id: 'user-alice-uuid' } }));
        return;
      }
      res.statusCode = 400;
      res.end(JSON.stringify({ error: 'invalid_grant', error_description: 'Invalid login credentials' }));
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${(server.address() as { port: number }).port}`, bodies, close: () => new Promise<void>((r) => server.close(() => r())) };
}

describe('Supabase test-user sessions (no login form)', () => {
  it('uses the supabase-js storage key', () => {
    expect(supabaseStorageKey('http://127.0.0.1:54321')).toBe('sb-127-auth-token');
    expect(supabaseStorageKey('https://abcd1234.supabase.co')).toBe('sb-abcd1234-auth-token');
  });

  it('writes @supabase/ssr cookies, chunked when long', () => {
    const short = ssrCookieValues('sb-x-auth-token', { access_token: 'a' });
    expect(short).toHaveLength(1);
    expect(short[0]!.value.startsWith('base64-')).toBe(true);
    expect(JSON.parse(Buffer.from(short[0]!.value.slice(7), 'base64url').toString())).toEqual({ access_token: 'a' });
    const long = ssrCookieValues('sb-x-auth-token', { access_token: 'a'.repeat(SSR_CHUNK * 2) });
    expect(long.map((c) => c.name)).toEqual(['sb-x-auth-token.0', 'sb-x-auth-token.1', 'sb-x-auth-token.2']);
    expect(long.every((c) => c.value.length <= SSR_CHUNK)).toBe(true);
  });

  it('builds a session that yields both a Bearer token and the SSR cookie for the app origin', () => {
    const state = buildSupabaseSessionState({ appUrl: 'http://localhost:3000', supabaseUrl: 'http://127.0.0.1:54321', session: { access_token: ACCESS, expires_in: 3600 } });
    const h = extractHeaders(state, new URL('http://localhost:3000/api/x'));
    expect(h.headers.Authorization).toBe(`Bearer ${ACCESS}`);
    expect(h.headers.Cookie).toMatch(/^sb-127-auth-token=base64-/);
    expect(holdsCredential(state, 'http://localhost:3000')).toBe(true);
    // Never for another origin.
    expect(() => extractHeaders(state, new URL('http://other.localhost:4000/'))).toThrow(/no credentials/);
  });

  it('signs a test user in, saves a 0600 session, and never echoes the password', async () => {
    const supa = await fakeSupabaseAuth();
    const root = tmp('dr-supa-');
    try {
      const { file } = await supabaseLogin({ root, name: 'alice', appUrl: 'http://127.0.0.1:3000', supabaseUrl: supa.url, anonKey: 'anon-key-123', email: 'alice@test.local', password: 'pw-alice-secret' });
      if (process.platform !== 'win32') expect(fs.statSync(file).mode & 0o777).toBe(0o600); // POSIX modes only
      expect(loadSession(root, 'alice').origins[0]!.localStorage[0]!.name).toBe('sb-127-auth-token');
      expect(fs.readFileSync(path.join(root, '.gitignore'), 'utf8')).toMatch(/\.deployready\//);
      const err = await signInSupabaseUser({ supabaseUrl: supa.url, anonKey: 'anon-key-123', email: 'alice@test.local', password: 'wrong-pw-value' }).catch((e: Error) => e);
      expect(String(err)).toMatch(/refused the sign-in \(HTTP 400\)/);
      expect(String(err)).not.toMatch(/wrong-pw-value|alice@test\.local/);
    } finally {
      await supa.close();
    }
  });

  it('refuses a remote Supabase host unless you declared you own it', async () => {
    const post = jest.fn();
    await expect(signInSupabaseUser({ supabaseUrl: 'https://abcd.supabase.co', anonKey: 'k', email: 'e', password: 'p', post })).rejects.toThrow(/--i-own-this-target abcd\.supabase\.co/);
    expect(post).not.toHaveBeenCalled();
  });

  it('the "supabase" session identity signs in at scan time and fills the user id from the token', async () => {
    const supa = await fakeSupabaseAuth();
    try {
      const { identities, problems } = parseIdentityConfigs([
        { name: 'alice', role: 'user', session: { provider: 'supabase', supabaseUrl: supa.url, emailEnv: 'ALICE_EMAIL', passwordEnv: 'ALICE_PASSWORD', anonKeyEnv: 'TEST_ANON_KEY' } },
        { name: 'leaky', role: 'user', session: { provider: 'supabase', supabaseUrl: supa.url, emailEnv: 'ALICE_EMAIL', passwordEnv: 'AWS_SECRET_ACCESS_KEY', anonKeyEnv: 'TEST_ANON_KEY' } },
      ]);
      expect(problems).toEqual([]);
      const env = { ALICE_EMAIL: 'alice@test.local', ALICE_PASSWORD: 'pw-alice-secret', TEST_ANON_KEY: 'anon-key-123', AWS_SECRET_ACCESS_KEY: 'pw-alice-secret' };
      const ids = await resolveIdentities(identities, { env, baseUrl: 'http://127.0.0.1:3000' });
      const alice = ids.find((i) => i.name === 'alice')!;
      expect(alice.unavailable).toBeUndefined();
      const h = await alice.provider!.headers();
      expect(h.Authorization).toBe(`Bearer ${ACCESS}`);
      expect(h.Cookie).toMatch(/sb-127-auth-token=/);
      expect(alice.provider!.claims?.sub).toBe('user-alice-uuid');
      const leaky = ids.find((i) => i.name === 'leaky')!;
      expect(leaky.provider).toBeUndefined();
      expect(leaky.unavailable).toMatch(/must be an env var name containing PASSWORD or PASS/);
      // The unrelated secret was never sent.
      expect(supa.bodies).toHaveLength(1);
      // A dry run signs nobody in.
      await resolveIdentities(identities, { env, baseUrl: 'http://127.0.0.1:3000', planOnly: true });
      expect(supa.bodies).toHaveLength(1);
    } finally {
      await supa.close();
    }
  });
});

// ---------------------------------------------------------------------------

describe('magic-link login (real Chromium when available)', () => {
  let chromiumOk = false;
  beforeAll(async () => {
    const pw = findPlaywright() as { chromium: { launch: () => Promise<{ close: () => Promise<void> }> } } | null;
    if (!pw) return;
    try {
      const b = await pw.chromium.launch();
      await b.close();
      chromiumOk = true;
    } catch {
      chromiumOk = false;
    }
  }, 60_000);

  async function servers() {
    const app = http.createServer((req, res) => {
      res.setHeader('Content-Type', 'text/html');
      if (req.url?.startsWith('/auth/callback')) {
        res.setHeader('Set-Cookie', 'app-session=s-123; Path=/; HttpOnly');
        res.end(`<html><body><script>localStorage.setItem('sb-127-auth-token', JSON.stringify({ access_token: '${ACCESS}' })); location.href = '/';</script></body></html>`);
        return;
      }
      res.end('<html><body>home</body></html>');
    });
    await new Promise<void>((r) => app.listen(0, '127.0.0.1', r));
    const appUrl = `http://127.0.0.1:${(app.address() as { port: number }).port}`;
    const idp = http.createServer((req, res) => {
      const u = new URL(req.url ?? '/', 'http://x');
      if (u.pathname === '/verify' && u.searchParams.get('token') === 'good') {
        res.writeHead(302, { Location: `${appUrl}/auth/callback#access_token=x` });
        return void res.end();
      }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body>Link expired</body></html>');
    });
    await new Promise<void>((r) => idp.listen(0, 'localhost', r));
    const idpUrl = `http://localhost:${(idp.address() as { port: number }).port}`;
    const close = async () => {
      await new Promise<void>((r) => app.close(() => r()));
      await new Promise<void>((r) => idp.close(() => r()));
    };
    return { appUrl, idpUrl, close };
  }

  it('follows the link back to the app and saves the session it stores', async () => {
    if (!chromiumOk) return console.warn('chromium unavailable: skipping');
    const s = await servers();
    try {
      const root = tmp('dr-ml-');
      const file = await magicLinkLogin({ root, name: 'alice', url: s.appUrl, link: `${s.idpUrl}/verify?token=good`, install: 'never', timeoutMs: 15_000 });
      if (process.platform !== 'win32') expect(fs.statSync(file).mode & 0o777).toBe(0o600); // POSIX modes only
      const h = extractHeaders(loadSession(root, 'alice'), new URL(`${s.appUrl}/api/me`));
      expect(h.headers.Authorization).toBe(`Bearer ${ACCESS}`);
      expect(h.headers.Cookie).toMatch(/app-session=/);
    } finally {
      await s.close();
    }
  }, 60_000);

  it('a stale link that never reaches the app saves nothing', async () => {
    if (!chromiumOk) return console.warn('chromium unavailable: skipping');
    const s = await servers();
    try {
      const root = tmp('dr-ml-');
      await expect(magicLinkLogin({ root, name: 'alice', url: s.appUrl, link: `${s.idpUrl}/verify?token=used`, install: 'never', timeoutMs: 3_000 })).rejects.toThrow(/did not end with a logged-in session/);
      expect(fs.existsSync(path.join(root, '.deployready', 'sessions', 'alice.json'))).toBe(false);
    } finally {
      await s.close();
    }
  }, 60_000);
});
