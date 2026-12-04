/**
 * Hosted project advisories (opt-in, read-only): the Supabase Management API reports the project's Auth settings, whether a
 * Postgres upgrade is available, and its security advisors. We turn the part a repo review cannot see into findings.
 *
 * Privilege: a personal access token (SUPABASE_ACCESS_TOKEN, or the env var named by --supabase-token-env) is enough. Only GET
 * requests are sent: `/config/auth`, `/upgrade/eligibility`, `/advisors/security`. No service-role key, no database password.
 * The token is sent only in the Authorization header; it is never printed, logged or written (errors are redacted).
 *
 * Every rule here is a configuration advisory: severity warning (or info), never critical.
 */
import * as fs from 'fs/promises';
import * as path from 'path';
import { makeFinding, makeNote } from '../utils/finding';
import { redact } from '../utils/redact';
import type { Finding } from '../types';
import { SupabaseHttp, type Transport } from './http';
import { MANAGEMENT_API } from './jwtDrift';
import { normalizeProjectUrl, projectRefFromUrl } from './keys';

/** The rule id of the "could not check" info note (a note, not a vulnerability rule). */
export const HOSTED_SKIPPED_RULE = 'supabase-hosted-skipped';

export const HOSTED_RULES = [
  'supabase-hosted-leaked-password-protection',
  'supabase-hosted-otp-expiry',
  'supabase-hosted-password-policy',
  'supabase-hosted-postgres-upgrade',
  'supabase-hosted-email-confirm',
  'supabase-hosted-advisor',
] as const;

const CONFIG_TOML = 'supabase/config.toml';
const REF_RE = /^[a-z0-9]{10,40}$/;
const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

export interface HostedSnapshot {
  /** `GET /config/auth`, or undefined when that endpoint was not readable. */
  auth?: Record<string, unknown>;
  /** `GET /upgrade/eligibility`. */
  upgrade?: Record<string, unknown>;
  /** `GET /advisors/security` (`{ lints: [...] }`). */
  advisors?: unknown;
  /** Endpoints that could not be read, with a token-free reason. */
  unavailable: { endpoint: string; reason: string }[];
}

export class HostedAuthError extends Error {}

function asObject(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : undefined;
}

/** Project ref: explicit flag, config.toml project_id (only when it looks like a ref), the project's .env URL host, then supabase/.temp/project-ref. */
export async function resolveProjectRef(projectPath: string, explicit: string | undefined, detectedUrl: string | undefined, envUrl: string | undefined): Promise<string | undefined> {
  const e = explicit?.trim();
  if (e) return REF_RE.test(e) ? e : undefined;
  const read = (...p: string[]): Promise<string> => fs.readFile(path.join(projectPath, ...p), 'utf8').catch(() => '');
  const toml = await read('supabase', 'config.toml');
  const pid = /^\s*project_id\s*=\s*["']([^"']+)["']/m.exec(toml)?.[1];
  if (pid && /^[a-z]{20}$/.test(pid)) return pid;
  for (const u of [detectedUrl, envUrl]) {
    const r = u ? projectRefFromUrl(normalizeProjectUrl(u)) : undefined;
    if (r) return r;
  }
  for (const name of ['.env', '.env.local', '.env.development']) {
    const m = /^\s*(?:export\s+)?(?:VITE_|NEXT_PUBLIC_|PUBLIC_|EXPO_PUBLIC_)?SUPABASE_URL\s*=\s*["']?([^\s"'#]+)/m.exec(await read(name));
    const r = m ? projectRefFromUrl(m[1]) : undefined;
    if (r) return r;
  }
  const temp = (await read('supabase', '.temp', 'project-ref')).trim();
  return REF_RE.test(temp) ? temp : undefined;
}

/** The access token: the env var named by --supabase-token-env, else an explicit value, else SUPABASE_ACCESS_TOKEN. */
export function resolveHostedToken(env: NodeJS.ProcessEnv, opts: { tokenEnv?: string; accessToken?: string }): { token?: string; error?: string } {
  if (opts.tokenEnv !== undefined) {
    if (!ENV_NAME_RE.test(opts.tokenEnv)) return { error: '--supabase-token-env must be the NAME of an environment variable (not the token itself).' };
    const t = (env[opts.tokenEnv] ?? '').trim();
    return t ? { token: t } : { error: `environment variable ${opts.tokenEnv} is empty or not set.` };
  }
  const t = (opts.accessToken ?? env.SUPABASE_ACCESS_TOKEN ?? '').trim();
  return t ? { token: t } : { error: 'no access token (set SUPABASE_ACCESS_TOKEN, or pass --supabase-token-env NAME).' };
}

export async function fetchHostedSnapshot(ref: string, token: string, deps: { transport?: Transport; origin?: string } = {}): Promise<HostedSnapshot> {
  const http = new SupabaseHttp({ origin: deps.origin ?? MANAGEMENT_API, transport: deps.transport, minIntervalMs: 0, maxRequests: 6 });
  const snap: HostedSnapshot = { unavailable: [] };
  const get = async (endpoint: string): Promise<unknown | undefined> => {
    const res = await http.request({
      method: 'GET',
      path: `/v1/projects/${encodeURIComponent(ref)}/${endpoint}`,
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
    });
    if (res.status === 401) throw new HostedAuthError('the Management API refused the access token (HTTP 401)');
    if (res.status !== 200) {
      snap.unavailable.push({ endpoint, reason: res.status === 403 ? 'the token cannot read it (HTTP 403)' : res.status === 404 ? 'not offered for this project (HTTP 404)' : `HTTP ${res.status}` });
      return undefined;
    }
    try {
      return JSON.parse(res.bodyText);
    } catch {
      snap.unavailable.push({ endpoint, reason: 'the answer was not JSON' });
      return undefined;
    }
  };
  snap.auth = asObject(await get('config/auth'));
  snap.upgrade = asObject(await get('upgrade/eligibility'));
  snap.advisors = await get('advisors/security');
  return snap;
}

const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : typeof v === 'string' && /^\d+$/.test(v) ? Number(v) : undefined);

function advisory(
  rule: (typeof HOSTED_RULES)[number],
  title: string,
  description: string,
  recommendation: string,
  evidence: string,
  extra: Partial<Finding> = {},
): Finding {
  return makeFinding({
    rule,
    title,
    severity: 'warning',
    category: 'security',
    source: 'static',
    owasp: 'A07:2025',
    cwe: 'CWE-1188',
    description,
    recommendation,
    evidence,
    ...extra,
  });
}

/** Auth settings the repo cannot show: the hosted project's real values. Absent fields produce nothing (we only flag what the API reports). */
export function authFindings(auth: Record<string, unknown>, source: string): Finding[] {
  const out: Finding[] = [];
  const at = { file: CONFIG_TOML };
  if (auth.password_hibp_enabled === false) {
    out.push(
      advisory(
        'supabase-hosted-leaked-password-protection',
        'Leaked-password protection is off on the hosted project',
        `${source} reports password_hibp_enabled = false. Users can sign up with passwords that already appear in public breach lists, so credential-stuffing attacks against your accounts succeed far more often.`,
        'Turn on "Prevent use of leaked passwords" (Dashboard > Authentication > Providers > Email; it needs a plan that offers it). The setting lives on the hosted project, not in config.toml, so this advisory cannot be cleared from the repo.',
        'hosted auth config: password_hibp_enabled=false',
        at,
      ),
    );
  }
  for (const key of ['mailer_otp_exp', 'sms_otp_exp'] as const) {
    const v = num(auth[key]);
    if (v !== undefined && v > 3600) {
      out.push(
        advisory(
          'supabase-hosted-otp-expiry',
          `One-time codes and magic links stay valid for ${v} seconds (more than an hour)`,
          `${source} reports ${key} = ${v}. A code or link that lives this long can be reused from a leaked inbox, browser history or log, and gives a guessing attack more time.`,
          `Set the OTP expiry to 3600 seconds or less (Dashboard > Authentication > ${key === 'mailer_otp_exp' ? 'Providers > Email' : 'Providers > Phone'}, or otp_expiry in ${CONFIG_TOML} for local parity); shorter is better.`,
          `hosted auth config: ${key}=${v}`,
          at,
        ),
      );
    }
  }
  const minLen = num(auth.password_min_length);
  const required = typeof auth.password_required_characters === 'string' ? auth.password_required_characters : '';
  if (minLen !== undefined && minLen < 8) {
    out.push(
      advisory(
        'supabase-hosted-password-policy',
        `The hosted minimum password length is ${minLen}`,
        `${source} reports password_min_length = ${minLen}. Very short passwords fall to online guessing and credential stuffing.`,
        `Raise the minimum to at least 8 (10 or more is better), and require mixed character classes if your users can handle it: Dashboard > Authentication > Policies, or minimum_password_length / password_requirements in ${CONFIG_TOML}.`,
        `hosted auth config: password_min_length=${minLen}`,
        at,
      ),
    );
  } else if (minLen !== undefined && minLen < 10 && !required) {
    out.push({
      ...advisory(
        'supabase-hosted-password-policy',
        `The hosted password policy is weak: minimum length ${minLen}, no required character classes`,
        `${source} reports password_min_length = ${minLen} and no password_required_characters.`,
        `Raise the minimum length to 10 or more, or require lower case, upper case and digits (Dashboard > Authentication > Policies).`,
        `hosted auth config: password_min_length=${minLen}, password_required_characters=""`,
        at,
      ),
      severity: 'info',
    });
  }
  if (auth.mailer_autoconfirm === true) {
    out.push(
      advisory(
        'supabase-hosted-email-confirm',
        'Email confirmation is off: anyone can sign up with an address they do not own',
        `${source} reports mailer_autoconfirm = true, so new accounts are active without proving they own the email. Attackers can register as someone else's address, squat on accounts, and bypass checks that trust a verified email.`,
        `Turn on "Confirm email" (Dashboard > Authentication > Providers > Email, or enable_confirmations = true under [auth.email] in ${CONFIG_TOML}). If you disabled it for local testing, keep it on in production.`,
        'hosted auth config: mailer_autoconfirm=true',
        at,
      ),
    );
  }
  return out;
}

/** Only an upgrade the API says is available (eligible, with target versions) is flagged. No version arithmetic of our own. */
export function upgradeFindings(up: Record<string, unknown>, source: string): Finding[] {
  const targets = Array.isArray(up.target_upgrade_versions) ? (up.target_upgrade_versions as unknown[]) : [];
  const names = targets
    .map((t) => {
      const o = asObject(t);
      return typeof o?.app_version === 'string' ? o.app_version : typeof o?.postgres_version === 'string' ? o.postgres_version : typeof t === 'string' ? t : '';
    })
    .filter(Boolean);
  if (up.eligible !== true || targets.length === 0) return [];
  const current = typeof up.current_app_version === 'string' ? up.current_app_version : 'unknown';
  const latest = typeof up.latest_app_version === 'string' ? up.latest_app_version : names[names.length - 1];
  return [
    advisory(
      'supabase-hosted-postgres-upgrade',
      `A Postgres upgrade is available for the hosted project (${current}${latest ? ` to ${latest}` : ''})`,
      `${source} reports the project is eligible for a Postgres upgrade. Older Supabase Postgres images stop receiving security patches, and known database vulnerabilities stay open until you upgrade.`,
      'Review the upgrade notes, take a backup, and upgrade from Dashboard > Settings > Infrastructure when you have a maintenance window. This advisory reports availability only; it does not judge whether your version is vulnerable.',
      `hosted upgrade eligibility: current=${current}${latest ? ` latest=${latest}` : ''}`,
    ),
  ];
}

interface Lint {
  name?: unknown;
  title?: unknown;
  level?: unknown;
  description?: unknown;
  detail?: unknown;
  remediation?: unknown;
  metadata?: unknown;
}

/** Security advisors the platform computed (RLS, exposed views, mutable search_path, ...). ERROR/WARN become warnings, INFO stays info; one finding per lint. */
export function advisorFindings(payload: unknown, source: string): Finding[] {
  const o = asObject(payload);
  const lints: Lint[] = Array.isArray(payload) ? payload : Array.isArray(o?.lints) ? (o!.lints as Lint[]) : [];
  const groups = new Map<string, Lint[]>();
  for (const l of lints) {
    const name = asObject(l) && typeof l.name === 'string' ? l.name : '';
    if (!name) continue;
    groups.set(name, [...(groups.get(name) ?? []), l]);
  }
  const out: Finding[] = [];
  for (const [name, items] of groups) {
    const first = items[0]!;
    const level = String(first.level ?? '').toUpperCase();
    const title = typeof first.title === 'string' ? first.title : name;
    const objects = items
      .map((i) => {
        const m = asObject(i.metadata);
        return [m?.schema, m?.name].filter((x): x is string => typeof x === 'string').join('.');
      })
      .filter(Boolean)
      .slice(0, 10);
    out.push(
      advisory(
        'supabase-hosted-advisor',
        `Supabase security advisor: ${title}${items.length > 1 ? ` (${items.length} items)` : ''}`,
        redact(`${source} lists this security advisor${typeof first.description === 'string' ? `: ${first.description}` : '.'}`),
        typeof first.remediation === 'string' ? `See ${first.remediation}` : 'Open the Security Advisor in the Supabase dashboard for the affected objects and the suggested fix.',
        redact(`advisor ${name} level=${level || 'unknown'}${objects.length ? ` objects=${objects.join(', ')}` : ''}`),
        { severity: level === 'INFO' ? 'info' : 'warning', endpoint: `supabase-advisor/${name}`, owasp: 'A05:2025' },
      ),
    );
  }
  return out;
}

export function hostedFindings(snap: HostedSnapshot, source: string): Finding[] {
  return [
    ...(snap.auth ? authFindings(snap.auth, source) : []),
    ...(snap.upgrade ? upgradeFindings(snap.upgrade, source) : []),
    ...(snap.advisors !== undefined ? advisorFindings(snap.advisors, source) : []),
  ];
}

export function hostedSkippedNote(reason: string): Finding {
  return makeNote({
    rule: HOSTED_SKIPPED_RULE,
    title: 'Hosted Supabase checks skipped',
    category: 'security',
    source: 'static',
    description: `Hosted Supabase checks skipped: ${reason}`,
    recommendation: 'Set SUPABASE_ACCESS_TOKEN (a read-only personal access token; see docs/SUPABASE-HOSTED-CHECKS.md) and pass --project-ref if the project cannot be found, then run with --supabase-hosted.',
  });
}
