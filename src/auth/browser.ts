/**
 * Playwright-driven session capture: `record` (manual, headed) and `login`
 * (scripted form login for test accounts). Playwright is an optional runtime
 * dependency, loaded lazily so the rest of the CLI never needs it.
 */
import * as readline from 'readline';
import { assertActiveTarget } from '../active/scope';
import { ensureGitignored, findBearer, saveSession, type SessionState, type StoredOrigin } from './session';
import { installChromium, isMissingBrowserError, loadPlaywright, type InstallMode, type RuntimeDeps } from './playwrightRuntime';

/* eslint-disable @typescript-eslint/no-explicit-any */
export function hasDisplay(env: NodeJS.ProcessEnv = process.env, platform = process.platform): boolean {
  return platform !== 'linux' || Boolean(env.DISPLAY || env.WAYLAND_DISPLAY);
}

/** Options shared by every browser-driven command. */
export interface BrowserRuntimeOptions {
  /** Install Playwright/Chromium when missing: auto (--install-browser), prompt (interactive only) or never. */
  install?: InstallMode;
  /** Test hook: runtime dependencies (require, installer, prompt). */
  runtime?: RuntimeDeps;
}

async function launch(o: BrowserRuntimeOptions, headless: boolean): Promise<any> {
  const mode = o.install ?? 'prompt';
  const pw: any = await loadPlaywright(mode, o.runtime);
  const fail = (err: unknown): Error => {
    const msg = String((err as Error).message).split('\n')[0] ?? '';
    return new Error(
      `Could not launch Chromium (${msg.slice(0, 160)}). Install it with \`npx playwright install chromium\` (or re-run with --install-browser)${
        headless ? '' : ', and run this where a browser window can open (not a headless server/CI)'
      }.`,
    );
  };
  try {
    return await pw.chromium.launch({ headless });
  } catch (err) {
    // Playwright is there but its browser is not: download it when allowed, then retry once.
    if (!isMissingBrowserError(err) || mode !== 'auto') throw fail(err);
    installChromium(o.runtime);
    try {
      return await pw.chromium.launch({ headless });
    } catch (err2) {
      throw fail(err2);
    }
  }
}

/** Capture cookies + localStorage + sessionStorage for every open page's origin. */
async function capture(context: any): Promise<StoredOrigin[]> {
  const state = await context.storageState();
  const origins: StoredOrigin[] = (state.origins ?? []).map((o: any) => ({ origin: o.origin, localStorage: o.localStorage ?? [] }));
  for (const page of context.pages()) {
    try {
      const origin = new URL(page.url()).origin;
      const ss: Array<{ name: string; value: string }> = await page.evaluate(
        "Object.keys(sessionStorage).map((k) => ({ name: k, value: sessionStorage.getItem(k) || '' }))",
      );
      let entry = origins.find((o) => o.origin === origin);
      if (!entry) origins.push((entry = { origin, localStorage: [] }));
      entry.sessionStorage = ss;
    } catch {
      /* page closed or about:blank */
    }
  }
  return origins;
}

async function snapshot(context: any, loginUrl: URL): Promise<SessionState> {
  const state = await context.storageState();
  return { cookies: state.cookies ?? [], origins: await capture(context), deployreadyOrigin: loginUrl.origin };
}

async function persist(context: any, root: string, name: string, loginUrl: URL): Promise<string> {
  return saveSession(root, name, await snapshot(context, loginUrl));
}

/** Does the browser hold a credential for `origin` (a cookie for its host, or a JWT in its storage)? */
export function holdsCredential(state: SessionState, origin: string): boolean {
  const host = new URL(origin).hostname.toLowerCase();
  const cookie = state.cookies.some((c) => {
    const d = c.domain.toLowerCase().replace(/^\./, '');
    return host === d || host.endsWith(`.${d}`);
  });
  const entries = state.origins.filter((o) => o.origin === origin).flatMap((o) => [...(o.localStorage ?? []), ...(o.sessionStorage ?? [])]);
  return cookie || findBearer(entries) !== null;
}

export const HEADLESS_ALTERNATIVES =
  'On a headless machine use `deployready auth login` (password form), `deployready auth magic-link` (a sign-in link from your local mail catcher) or `deployready auth supabase` (Supabase test user, no browser needed).';

export interface RecordOptions extends BrowserRuntimeOptions {
  root: string;
  name: string;
  url: string;
  ownedHosts?: string[];
  /** Resolves when the user is done (default: wait for Enter on stdin). */
  waitForUser?: () => Promise<void>;
  log?: (msg: string) => void;
}

function waitForEnter(): Promise<void> {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    rl.question('', () => {
      rl.close();
      resolve();
    });
  });
}

export async function recordSession(o: RecordOptions): Promise<string> {
  const log = o.log ?? (() => {});
  const url = assertActiveTarget(o.url, o.ownedHosts ?? []);
  if (!o.waitForUser && !hasDisplay()) {
    throw new Error(
      `\`auth record\` opens a visible browser window and needs a desktop display (no DISPLAY/WAYLAND_DISPLAY here). Run it on your own machine for Google/GitHub/OAuth logins. ${HEADLESS_ALTERNATIVES}`,
    );
  }
  const browser = await launch(o, false);
  try {
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.goto(url.href);
    log('A browser window is open. Log in there, then come back here and press Enter to save the session.');
    await (o.waitForUser ?? waitForEnter)();
    const file = await persist(context, o.root, o.name, url);
    ensureGitignored(o.root);
    return file;
  } finally {
    await browser.close().catch(() => {});
  }
}

export interface LoginOptions extends BrowserRuntimeOptions {
  root: string;
  name: string;
  url: string;
  username: string;
  password: string;
  usernameSelector?: string;
  passwordSelector?: string;
  submitSelector?: string;
  ownedHosts?: string[];
  headless?: boolean;
  timeoutMs?: number;
}

const USER_SEL = 'input[type="email"], input[autocomplete="username"], input[name*="user" i], input[name*="email" i], input[name*="login" i], input[id*="user" i], input[id*="email" i], input[type="text"]';
const PASS_SEL = 'input[type="password"]';
const SUBMIT_SEL = 'button[type="submit"], input[type="submit"], form button:not([type="button"])';
const CAPTCHA_SEL = 'iframe[src*="recaptcha"], iframe[src*="hcaptcha"], iframe[src*="turnstile"], .g-recaptcha, .h-captcha, .cf-turnstile';
const MFA_SEL = 'input[autocomplete="one-time-code"], input[name*="otp" i], input[name*="totp" i], input[name*="mfa" i], input[name*="2fa" i]';
const MFA_TEXT = /(two[- ]factor|2fa|verification code|authenticator app|one[- ]time (code|password)|enter the code)/i;

async function challenge(page: any): Promise<string | null> {
  if (await page.locator(CAPTCHA_SEL).count()) return 'CAPTCHA';
  if (await page.locator(MFA_SEL).count()) return 'MFA';
  const text: string = await page.evaluate("document.body ? document.body.innerText : ''").catch(() => '');
  return MFA_TEXT.test(text) ? 'MFA' : null;
}

export async function scriptedLogin(o: LoginOptions): Promise<string> {
  const url = assertActiveTarget(o.url, o.ownedHosts ?? []);
  const timeout = o.timeoutMs ?? 20_000;
  const browser = await launch(o, o.headless ?? true);
  const useRecord = 'Use `deployready auth record` to log in by hand instead.';
  try {
    const context = await browser.newContext();
    const page = await context.newPage();
    page.setDefaultTimeout(timeout);
    await page.goto(url.href, { waitUntil: 'load' });

    const blocked = await challenge(page);
    if (blocked === 'CAPTCHA') throw new Error(`The login page shows a CAPTCHA, which cannot be scripted. ${useRecord}`);

    const userField = page.locator(o.usernameSelector ?? USER_SEL).first();
    const passField = page.locator(o.passwordSelector ?? PASS_SEL).first();
    if (!(await userField.count()) || !(await passField.count())) {
      throw new Error('Could not find the username/password fields. Pass --username-selector and --password-selector, or use `deployready auth record`.');
    }
    await userField.fill(o.username);
    await passField.fill(o.password);
    const submit = page.locator(o.submitSelector ?? SUBMIT_SEL).first();
    const nav = page.waitForLoadState('networkidle').catch(() => {});
    if (await submit.count()) await submit.click();
    else await passField.press('Enter');
    await page.waitForTimeout(250);
    await nav;
    await page.waitForLoadState('load').catch(() => {});

    const after = await challenge(page);
    if (after) throw new Error(`The site is asking for ${after === 'MFA' ? 'a second factor (MFA/2FA)' : 'a CAPTCHA'}, which cannot be scripted. ${useRecord}`);
    if (await page.locator(PASS_SEL).count()) {
      throw new Error('Login did not complete: the password field is still showing. Check the test account credentials and selectors (no values were printed).');
    }
    const file = await persist(context, o.root, o.name, url);
    ensureGitignored(o.root);
    return file;
  } finally {
    await browser.close().catch(() => {});
  }
}

// ---------------------------------------------------------------------------
// Magic-link / emailed sign-in link (0.8.2)
// ---------------------------------------------------------------------------

export interface MagicLinkOptions extends BrowserRuntimeOptions {
  root: string;
  name: string;
  /** The app's base URL: the session is saved for this origin only (loopback, or a host you own). */
  url: string;
  /** The sign-in link (a secret; read from an env var by the CLI). */
  link: string;
  ownedHosts?: string[];
  headless?: boolean;
  timeoutMs?: number;
}

/**
 * Open an emailed sign-in link (magic link, OTP link, invite link) in a headless
 * browser, follow the redirects back to the app, wait until the app holds a
 * session, and save it. Works for passwordless and OAuth-configured apps whose
 * test users can get a link (e.g. Supabase local Inbucket/Mailpit, or an admin
 * "generate link" call). The link itself is never printed.
 */
export async function magicLinkLogin(o: MagicLinkOptions): Promise<string> {
  const app = assertActiveTarget(o.url, o.ownedHosts ?? []);
  let link: URL;
  try {
    link = new URL(o.link);
  } catch {
    throw new Error('The sign-in link is not a valid URL (its value is not shown).');
  }
  if ((link.protocol !== 'http:' && link.protocol !== 'https:') || link.username || link.password) {
    throw new Error('The sign-in link must be an http(s) URL without embedded credentials (its value is not shown).');
  }
  const timeout = o.timeoutMs ?? 30_000;
  const browser = await launch(o, o.headless ?? true);
  try {
    const context = await browser.newContext();
    const page = await context.newPage();
    page.setDefaultTimeout(timeout);
    await page.goto(link.href, { waitUntil: 'load' });
    // The link must land back on the app: a session for another site is never saved.
    const deadline = Date.now() + timeout;
    let state: SessionState | null = null;
    while (Date.now() < deadline) {
      await page.waitForLoadState('networkidle').catch(() => {});
      let here: string | null = null;
      try {
        here = new URL(page.url()).origin;
      } catch {
        here = null;
      }
      if (here === app.origin) {
        state = await snapshot(context, app);
        if (holdsCredential(state, app.origin)) break;
      }
      state = null;
      await page.waitForTimeout(400);
    }
    if (!state) {
      let where = 'another site';
      try {
        where = new URL(page.url()).origin === app.origin ? 'the app, but no session was stored' : `${new URL(page.url()).host}`;
      } catch {
        /* about:blank */
      }
      throw new Error(`The sign-in link did not end with a logged-in session on ${app.origin} (ended on ${where}). Check that the link is fresh (they are single-use) and that its redirect points at ${app.origin}.`);
    }
    const file = saveSession(o.root, o.name, state);
    ensureGitignored(o.root);
    return file;
  } finally {
    await browser.close().catch(() => {});
  }
}

/**
 * Open the app with a prepared session (cookies + localStorage injected before
 * any page script runs), let the app refresh or normalise it, and save what the
 * browser then holds. Used by `auth supabase --verify-in-browser`.
 */
export async function verifySessionInBrowser(o: BrowserRuntimeOptions & { root: string; name: string; url: string; state: SessionState; ownedHosts?: string[]; timeoutMs?: number }): Promise<string> {
  const app = assertActiveTarget(o.url, o.ownedHosts ?? []);
  const browser = await launch(o, true);
  try {
    const context = await browser.newContext();
    if (o.state.cookies.length) await context.addCookies(o.state.cookies.map((c) => ({ ...c, sameSite: c.sameSite === 'Strict' || c.sameSite === 'None' ? c.sameSite : 'Lax' })));
    const local = o.state.origins.find((x) => x.origin === app.origin)?.localStorage ?? [];
    // A string script (this package is compiled without DOM types); values are passed as JSON, never interpolated raw.
    await context.addInitScript({
      content: `(() => { const o = ${JSON.stringify(app.origin)}; const items = ${JSON.stringify(local)}; if (location.origin !== o) return; for (const it of items) if (localStorage.getItem(it.name) === null) localStorage.setItem(it.name, it.value); })();`,
    });
    const page = await context.newPage();
    page.setDefaultTimeout(o.timeoutMs ?? 30_000);
    await page.goto(app.href, { waitUntil: 'load' });
    await page.waitForLoadState('networkidle').catch(() => {});
    const state = await snapshot(context, app);
    if (!holdsCredential(state, app.origin)) {
      throw new Error(`The app at ${app.origin} dropped the session (no cookie or token left after loading it). Check the Supabase URL/anon key the app uses.`);
    }
    const file = saveSession(o.root, o.name, state);
    ensureGitignored(o.root);
    return file;
  } finally {
    await browser.close().catch(() => {});
  }
}
