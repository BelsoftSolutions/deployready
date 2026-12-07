/**
 * Supabase test-user sessions without a login form (0.8.2).
 *
 * Many AI-built apps only show "Continue with Google" or a magic-link box, so a
 * scripted form login cannot work. Supabase itself still accepts an email +
 * password sign-in for a TEST user you create in your local/staging project
 * (Studio → Authentication → Add user, or `auth.admin.createUser`). This module
 * signs that user in against Supabase Auth and writes the session the way
 * supabase-js and @supabase/ssr store it:
 *
 *   localStorage  sb-<ref>-auth-token = JSON session            (browser client)
 *   cookie        sb-<ref>-auth-token[.0, .1, …] = base64-<…>   (SSR / Next.js)
 *
 * so the active scan can send both a Bearer token and the session cookie. No
 * browser is needed. Credentials come from env vars only and are never printed;
 * the Supabase URL must be loopback or a host you declared you own.
 */
import axios from 'axios';
import { assertActiveTarget } from '../active/scope';
import { ensureGitignored, saveSession, type SessionState, type StoredCookie } from './session';

export interface SupabaseAuthSession {
  access_token: string;
  refresh_token?: string;
  expires_in?: number;
  expires_at?: number;
  token_type?: string;
  user?: Record<string, unknown>;
  [k: string]: unknown;
}

/**
 * How the app's Supabase library stores the session cookie:
 *   base64url     @supabase/ssr ≥ 0.5      `base64-` + base64url(JSON session)
 *   raw           @supabase/ssr < 0.5      the JSON session
 *   auth-helpers  @supabase/auth-helpers-* `[access_token, refresh_token, provider_token, provider_refresh_token, factors]`
 */
export type CookieEncoding = 'base64url' | 'raw' | 'auth-helpers';
export const COOKIE_ENCODINGS: readonly CookieEncoding[] = ['base64url', 'raw', 'auth-helpers'];

/**
 * The cookie format of the app's own Supabase library, from its package.json (0.8.2 validation:
 * expense.fyi on @supabase/auth-helpers-nextjs rejected the @supabase/ssr cookie with HTTP 401).
 * @supabase/ssr wins when both are present (it is what the auth-helpers migration moves to).
 */
export function detectCookieEncoding(pkg: { dependencies?: Record<string, unknown>; devDependencies?: Record<string, unknown> } | null): { encoding: CookieEncoding; why: string } {
  const deps: Record<string, unknown> = { ...(pkg?.devDependencies ?? {}), ...(pkg?.dependencies ?? {}) };
  const ssr = deps['@supabase/ssr'];
  if (typeof ssr === 'string') {
    const m = /(\d+)\.(\d+)/.exec(ssr);
    const old = m ? Number(m[1]) === 0 && Number(m[2]) < 5 : false;
    return old ? { encoding: 'raw', why: `@supabase/ssr ${ssr} (< 0.5 stores the JSON session)` } : { encoding: 'base64url', why: `@supabase/ssr ${ssr}` };
  }
  const helper = Object.keys(deps).find((d) => d.startsWith('@supabase/auth-helpers-'));
  if (helper) return { encoding: 'auth-helpers', why: `${helper} ${String(deps[helper])}` };
  return { encoding: 'base64url', why: 'no @supabase/ssr or auth-helpers dependency found; using the @supabase/ssr ≥ 0.5 format' };
}

/** supabase-js default storage key: sb-<first label of the Supabase host>-auth-token. */
export function supabaseStorageKey(supabaseUrl: string): string {
  const host = new URL(supabaseUrl).hostname.replace(/^\[(.*)\]$/, '$1');
  return `sb-${host.split('.')[0]}-auth-token`;
}

/** @supabase/ssr chunk size (characters of the encoded value per cookie). */
export const SSR_CHUNK = 3180;

/** Cookie values the way @supabase/ssr writes them, chunked as `<key>.0`, `<key>.1`, … when long. */
export function ssrCookieValues(key: string, session: SupabaseAuthSession, encoding: CookieEncoding = 'base64url'): Array<{ name: string; value: string }> {
  const json = JSON.stringify(session);
  const value =
    encoding === 'base64url'
      ? `base64-${Buffer.from(json, 'utf8').toString('base64url')}`
      : encoding === 'auth-helpers'
        ? JSON.stringify([
            session.access_token,
            session.refresh_token ?? null,
            session.provider_token ?? null,
            session.provider_refresh_token ?? null,
            (session.user as { factors?: unknown } | undefined)?.factors ?? null,
          ])
        : encodeURIComponent(json);
  if (value.length <= SSR_CHUNK) return [{ name: key, value }];
  const out: Array<{ name: string; value: string }> = [];
  for (let i = 0; i * SSR_CHUNK < value.length; i++) out.push({ name: `${key}.${i}`, value: value.slice(i * SSR_CHUNK, (i + 1) * SSR_CHUNK) });
  return out;
}

export interface BuildStateOptions {
  appUrl: string;
  supabaseUrl: string;
  session: SupabaseAuthSession;
  storageKey?: string;
  cookieEncoding?: CookieEncoding;
}

/** A DeployReady session (the `auth record|login` format) holding a Supabase session for the app's origin. */
export function buildSupabaseSessionState(o: BuildStateOptions): SessionState {
  const app = new URL(o.appUrl);
  const key = o.storageKey ?? supabaseStorageKey(o.supabaseUrl);
  const expiresAt = typeof o.session.expires_at === 'number'
    ? o.session.expires_at
    : typeof o.session.expires_in === 'number'
      ? Math.floor(Date.now() / 1000) + o.session.expires_in
      : undefined;
  const session = expiresAt !== undefined ? { ...o.session, expires_at: expiresAt } : o.session;
  const cookies: StoredCookie[] = ssrCookieValues(key, session, o.cookieEncoding ?? 'base64url').map((c) => ({
    name: c.name,
    value: c.value,
    domain: app.hostname.replace(/^\[(.*)\]$/, '$1'),
    path: '/',
    ...(expiresAt !== undefined ? { expires: expiresAt } : {}),
    httpOnly: false,
    secure: app.protocol === 'https:',
    sameSite: 'Lax',
  }));
  return {
    cookies,
    origins: [{ origin: app.origin, localStorage: [{ name: key, value: JSON.stringify(session) }] }],
    deployreadyOrigin: app.origin,
  };
}

export interface SignInOptions {
  supabaseUrl: string;
  anonKey: string;
  email: string;
  password: string;
  ownedHosts?: readonly string[];
  timeoutMs?: number;
  /** Test hook. */
  post?: (url: string, body: unknown, headers: Record<string, string>) => Promise<{ status: number; data: unknown }>;
}

/** Password sign-in against Supabase Auth (`/auth/v1/token?grant_type=password`). Value-free errors. */
export async function signInSupabaseUser(o: SignInOptions): Promise<SupabaseAuthSession> {
  const base = assertActiveTarget(o.supabaseUrl, o.ownedHosts ?? []);
  const url = new URL('auth/v1/token?grant_type=password', base.href.endsWith('/') ? base.href : `${base.href}/`).toString();
  const headers = { apikey: o.anonKey, Authorization: `Bearer ${o.anonKey}`, 'Content-Type': 'application/json' };
  const post =
    o.post ??
    (async (u: string, body: unknown, h: Record<string, string>) => {
      const r = await axios.post(u, body, { headers: h, timeout: o.timeoutMs ?? 10_000, validateStatus: () => true, maxRedirects: 0 });
      return { status: r.status, data: r.data as unknown };
    });
  let res: { status: number; data: unknown };
  try {
    res = await post(url, { email: o.email, password: o.password }, headers);
  } catch (err) {
    throw new Error(`Could not reach Supabase Auth at ${base.origin} (${String((err as Error).message).split('\n')[0]?.slice(0, 120)}).`);
  }
  const data = (res.data ?? {}) as Record<string, unknown>;
  if (res.status === 400 || res.status === 401 || res.status === 422) {
    throw new Error(`Supabase refused the sign-in (HTTP ${res.status}): check the test user's email/password env vars and that email+password sign-in is enabled for this project. No values were printed.`);
  }
  if (res.status < 200 || res.status >= 300 || typeof data.access_token !== 'string') {
    throw new Error(`Supabase Auth answered HTTP ${res.status} without a session.`);
  }
  return data as SupabaseAuthSession;
}

export interface SupabaseLoginOptions extends Omit<SignInOptions, 'ownedHosts'> {
  root: string;
  name: string;
  appUrl: string;
  ownedHosts?: string[];
  storageKey?: string;
  cookieEncoding?: CookieEncoding;
}

/** Sign the test user in and save the session as `.deployready/sessions/<name>.json` (mode 0600). */
export async function supabaseLogin(o: SupabaseLoginOptions): Promise<{ file: string; state: SessionState }> {
  assertActiveTarget(o.appUrl, o.ownedHosts ?? []);
  if (o.storageKey !== undefined && !/^[A-Za-z0-9._-]{1,128}$/.test(o.storageKey)) throw new Error('--storage-key may only contain letters, digits, ".", "_" and "-".');
  const session = await signInSupabaseUser(o);
  const state = buildSupabaseSessionState({
    appUrl: o.appUrl,
    supabaseUrl: o.supabaseUrl,
    session,
    ...(o.storageKey ? { storageKey: o.storageKey } : {}),
    ...(o.cookieEncoding ? { cookieEncoding: o.cookieEncoding } : {}),
  });
  const file = saveSession(o.root, o.name, state);
  ensureGitignored(o.root);
  return { file, state };
}
