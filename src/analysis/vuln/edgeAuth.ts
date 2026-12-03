/**
 * Auth-guard detection and severity for Supabase Edge Functions (shared by the file-level check in edgeFn.ts and the
 * config.toml check in supabase/edgeFunctions.ts, so both report the same severity for the same function).
 *
 * The public anon key ships in every web bundle and satisfies `verify_jwt = true`, so a function is "callable by anyone" unless its
 * code checks the caller: a user (auth.getUser / getSession / JWT verify), a signature, a shared secret (cron header compared with
 * a server-only env value) or a looked-up capability token (format check + DB lookup + expiry / revocation).
 */
import { comparesSecretEnv } from './secretCompare';

export const SERVICE_RE = /SERVICE_ROLE|serviceRole|service_role|SUPABASE_SERVICE_KEY|SUPABASE_SECRET_KEY|\bsb_secret_|supabaseAdmin\b|createAdminClient/;
export const AUTH_CHECK_RE =
  /\.auth\.getUser\s*\(|\.auth\.getClaims\s*\(|\bgetUser\s*\(\s*(?:token|jwt)|\bjwtVerify\s*\(|\bjwt\.verify\s*\(|\bverify\s*\(\s*(?:token|jwt)|constructEvent(?:Async)?\s*\(|\bwebhooks?\.|timingSafeEqual|svix|\bverifySignature|crypto\.subtle\.(?:verify|sign)|\bhmac\b|createHmac|x-webhook-secret|webhook[-_]?secret|cron[-_]?secret|CRON_SECRET|x-cron|x-signature|stripe-signature|x-hub-signature|x-supabase-signature|x-shopify-hmac|WEBHOOK_SECRET|INTERNAL_SECRET|API_SECRET|\bgetSession\s*\(|auth\.admin\.getUserById|verifyAuth|requireAuth|authenticate\w*\s*\(|checkAuth|assertUser|getAuthUser|requireUser|\brequire(?:Admin|Moderator|Staff|Auth|User|Role|Mobile|Service|Session|Client|Caller|Org)\w*\s*\(|(?:Admin|Auth|Role|Permission)Guard|\bverif(?:y|icar)\w*(?:token|jwt|auth)\w*\s*\(|\b(?:protect|authorize|authorise)\w*\s*\(|isAuthenticated|ensureLoggedIn|withAuth|checkPermission|assertAdmin/i;
/** The caller's Authorization header is read at all: the function does some check of its own (a service-key compare, a custom token). */
export const AUTH_HEADER_RE = /headers\.get\(\s*['"]authorization['"]\s*\)|headers\.get\(\s*['"]x-(?:api|service|internal)[-\w]*key['"]\s*\)|\.headers\s*\[\s*['"]authorization['"]\s*\]/i;

/** Request value shaped like an opaque token / share id / invite code. */
const TOKEN_INPUT_RE = /\b(?:token|share_?token|invite_?code|access_?code|secret_?link|link_?id|share_?id|slug)\b/i;
/** A format / length check on that token before it is used (regex test, length bounds, uuid check). */
const TOKEN_FORMAT_RE = /\b[A-Za-z_]*(?:TOKEN|CODE|ID)[A-Za-z_]*_RE\w*\.test\s*\(|\/\^?[^/\n]*\{\d+,\d*\}[^/\n]*\$?\/\.test\s*\(|\.length\s*(?:<|>|!==?|<=|>=)\s*\d{2}|isUuid\s*\(|uuidValidate\s*\(/;
/** The token is looked up in the database (`.eq('token', token)`, `.match({ token })`, `where token =`). */
const TOKEN_LOOKUP_RE = /\.(?:eq|match|filter)\s*\(\s*(?:['"`][\w.]*(?:token|code|slug|link|share)[\w.]*['"`]|\{[^}]*(?:token|code|slug)[^}]*\})|\.rpc\s*\(\s*['"`][^'"`]*(?:token|share|link|invite)[^'"`]*['"`]|where\s+\w*token\w*\s*=/i;
const TOKEN_EXPIRY_RE = /expires?_?at|expiry|expired|isExpired|\bexp\b\s*[<>]|valid_?until|ttl/i;
const TOKEN_REVOKED_RE = /revoked|is_?active|\bdisabled\b|deleted_?at|\bused_?at\b|\bconsumed\b|status\s*(?:[!=]==?|\.eq)/i;

export interface Guards {
  /** auth.getUser / getSession / JWT verification / an auth helper. */
  user: boolean;
  /** webhook signature or HMAC. */
  signature: boolean;
  /** a request header compared with a server-only secret. */
  secretCompare: boolean;
  /** a looked-up capability token with an expiry or revocation check. */
  capabilityToken: boolean;
  /** Any guard at all (user, signature, secret compare, or a custom Authorization header read). */
  any: boolean;
}

const USER_RE = /\.auth\.getUser\s*\(|\.auth\.getClaims\s*\(|\bgetSession\s*\(|\bjwtVerify\s*\(|\bjwt\.verify\s*\(|\bverify\s*\(\s*(?:token|jwt)|auth\.admin\.getUserById|\b(?:verifyAuth|requireAuth|requireUser|checkAuth|assertUser|getAuthUser|authenticate\w*|withAuth|isAuthenticated|ensureLoggedIn)\s*\(|\brequire(?:Admin|Moderator|Staff|Auth|User|Role|Mobile|Service|Session|Client|Caller|Org)\w*\s*\(|\bverif(?:y|icar)\w*(?:token|jwt|auth)\w*\s*\(/i;
const SIGNATURE_RE = /constructEvent(?:Async)?\s*\(|\bnew\s+Webhook\s*\(|\bverifySignature|crypto\.subtle\.(?:verify|sign)|\bcreateHmac\b|\btimingSafeEqual\b|\bsvix\b|stripe-signature|x-hub-signature|x-signature|x-shopify-hmac|x-slack-signature|x-twilio-signature/i;

/** A share / invite / reset token that is validated, looked up and checked for expiry or revocation. */
export function isTokenGated(source: string): boolean {
  if (!TOKEN_INPUT_RE.test(source) || !TOKEN_LOOKUP_RE.test(source)) return false;
  if (!(TOKEN_EXPIRY_RE.test(source) || TOKEN_REVOKED_RE.test(source))) return false;
  // the token must come from the request (body, query string or a path segment), not a constant
  if (!/\breq(?:uest)?\.(?:json|formData|text|url)\b|searchParams\.get\s*\(|\bawait\s+(?:req|request)\.json\s*\(|\bnew\s+URL\s*\(\s*req/.test(source)) return false;
  return TOKEN_FORMAT_RE.test(source) || (TOKEN_EXPIRY_RE.test(source) && TOKEN_REVOKED_RE.test(source));
}

/** Which kinds of caller check a function's code contains. */
export function detectGuards(source: string): Guards {
  const user = USER_RE.test(source);
  const signature = SIGNATURE_RE.test(source);
  const secretCompare = comparesSecretEnv(source);
  const capabilityToken = isTokenGated(source);
  const any = user || signature || secretCompare || AUTH_CHECK_RE.test(source) || AUTH_HEADER_RE.test(source);
  return { user, signature, secretCompare, capabilityToken, any };
}

const NON_SECRET_ENV_RE = /^(?:SUPABASE_URL|SUPABASE_ANON_KEY|SUPABASE_PUBLISHABLE_KEY|ANON_KEY|PUBLIC_\w+|NEXT_PUBLIC_\w+|VITE_\w+|\w*_URL|\w*_HOST|\w*_REGION|\w*_ENDPOINT|\w*_SCOPE|DENO_\w+|ENVIRONMENT|NODE_ENV|SITE_\w+|APP_\w+)$/;
const SECRET_ENV_NAME_RE = /secret|token|key|password|passwd|credential|private|client_?id|bearer|signing|\bpat\b/i;
const ENV_READ_RE = /(?:Deno\.env\.get|Bun\.env\.get)\s*\(\s*['"`]([A-Za-z0-9_]+)['"`]\s*\)|process\.env\.([A-Za-z0-9_]+)|process\.env\[\s*['"`]([A-Za-z0-9_]+)['"`]\s*\]/g;

/** Env values the function reads that look like third-party secrets (the Supabase URL / anon key are public). */
export function envSecrets(source: string): string[] {
  const out = new Set<string>();
  for (const m of source.matchAll(ENV_READ_RE)) {
    const n = m[1] ?? m[2] ?? m[3];
    if (n && SECRET_ENV_NAME_RE.test(n) && !NON_SECRET_ENV_RE.test(n) && !SERVICE_RE.test(n)) out.add(n);
  }
  return [...out];
}

const OUTBOUND_RE = /\bfetch\s*\(|\baxios(?:\.\w+)?\s*\(|\bnew\s+(?:OpenAI|Anthropic|Stripe|Resend|Twilio|SendGrid|Mailgun|Pusher|S3Client|Octokit|GoogleGenerativeAI|Replicate)\s*\(|\bgot\s*\(|\bky\s*\(/;
const UPSTREAM_WRITE_RE = /method\s*:\s*['"`](?:POST|PUT|PATCH|DELETE)['"`]/i;
const BODY_RE = /\breq(?:uest)?\.(?:json|formData|text)\s*\(|searchParams\.get\(/;
const DB_WRITE_RE = /\.(?:insert|update|delete|upsert)\s*\(|\.rpc\s*\(|auth\.admin\.|\.storage\b[\s\S]{0,60}\.(?:upload|remove)\s*\(/;
/** The response hands back a credential obtained with the app's own secrets. */
const RETURNS_TOKEN_RE = /(?:Response(?:\.json)?\s*\([\s\S]{0,200}?|return\s+[\s\S]{0,120}?|json\s*\([\s\S]{0,120}?)\b(?:access_?token|id_?token|refresh_?token|session_?token|api_?key|client_?secret|credentials?|bearer|sas_?token|signed_?token|jwt)\b/i;
const MINTS_TOKEN_RE = /grant_type|client_credentials|\/oauth2?\/|\/token\b|\bSignJWT\b|\bjwt\.sign\s*\(|\bgenerate(?:Access)?Token\b|\bcreateSignedToken\b|\bgetAccessToken\s*\(/i;
/** Endpoints that are public by design (health checks, feeds, unsubscribe links, webhooks). */
const PUBLIC_NAME_RE = /(?:webhook|health|ping|public|unsubscribe|redirect|pixel|og-|sitemap|rss|feed)/i;
const GUEST_FLOW_NAME_RE = /(?:^|[-_])(?:coupon|promo|voucher|guest|checkout|order|cart|booking|quote|waitlist|subscribe|newsletter|contact)(?:$|[-_])/i;

/** Flows that must work without a session: sign-up, password reset, OAuth callback, unsubscribe link, email confirm. */
const PUBLIC_FLOW_NAME_RE = /(?:^|[-_])(?:sign-?up|register|login|sign-?in|password|reset|forgot|unsubscribe|verify|confirm|oauth|callback|magic-?link|invite|accept|coupon|promo|voucher|guest|checkout|order|cart|booking|quote|waitlist|subscribe|newsletter|contact)(?:$|[-_])/i;
/** ... that read the one-time value the flow is built on (OAuth state/code, an emailed token, an OTP, the email). */
const ONE_TIME_INPUT_RE = /searchParams\.get\(\s*['"`](?:state|token|code|otp|email)['"`]|\{[^}]*\b(?:state|token|code|otp|email)\b[^}]*\}\s*=\s*(?:await\s+)?(?:req|request)\.json\s*\(/;
const HARD_PUBLIC_NAME_RE = /(?:^|[-_])(?:unsubscribe|webhook|webhooks|public)(?:$|[-_])/i;
const OPAQUE_TOKEN_INPUT_RE = /searchParams\.get\(\s*['"`](?:state|token|code|otp)['"`]/;
const RATE_LIMIT_RE = /rate[-_ ]?limit|ratelimit|too many requests|\b429\b|\bthrottle/i;

export type EdgeAuthKind = 'no-auth' | 'token-vending' | 'token-gated';
export interface EdgeAuthVerdict {
  kind: EdgeAuthKind;
  severity: 'critical' | 'warning' | 'info';
  service: boolean;
  writes: boolean;
  secrets: string[];
  /** A public-by-design flow (sign-up, OAuth / email link, coupon, guest checkout) that reads an opaque one-time value or is rate limited. */
  publicFlow?: boolean;
}

/**
 * Verdict for one function (the text of its entry file plus relative imports). `null` when the function is guarded, does not use
 * privileged credentials, or is not interesting. `verifyJwt` is only informational (the anon key passes `verify_jwt = true`).
 */
export function edgeAuthVerdict(name: string, source: string, requireServe = true): EdgeAuthVerdict | null {
  if (requireServe && !/\bDeno\.serve\b|\bserve\s*\(|export\s+default\s*\{?\s*(?:async\s+)?fetch|export\s+default\s+async/.test(source)) return null;
  const service = SERVICE_RE.test(source) && /createClient\s*\(|createAdminClient|supabaseAdmin/.test(source);
  const secrets = envSecrets(source);
  const outbound = OUTBOUND_RE.test(source);
  const usesSecrets = secrets.length > 0 && outbound;
  if (!service && !usesSecrets) return null;
  const g = detectGuards(source);
  if (g.any) return null;
  // a forwarded caller JWT keeps queries under RLS as the caller
  if (!service && /global\s*:\s*\{\s*headers\s*:\s*\{\s*Authorization/i.test(source) && /\.from\s*\(/.test(source)) return null;
  const dbWrites = DB_WRITE_RE.test(source);
  const upstreamWrite = UPSTREAM_WRITE_RE.test(source);
  const writes = dbWrites || upstreamWrite;
  const vends = secrets.length > 0 && MINTS_TOKEN_RE.test(source) && RETURNS_TOKEN_RE.test(source);
  const publicName = PUBLIC_NAME_RE.test(name);
  if (g.capabilityToken) return { kind: 'token-gated', severity: 'info', service, writes, secrets };
  if (vends) return { kind: 'token-vending', severity: publicName && !/token|auth|session|login|credential/i.test(name) ? 'warning' : 'critical', service, writes, secrets };
  const publicFlow = PUBLIC_FLOW_NAME_RE.test(name) && (ONE_TIME_INPUT_RE.test(source) || RATE_LIMIT_RE.test(source));
  if (publicName) return { kind: 'no-auth', severity: 'info', service, writes, secrets, publicFlow };
  // a public-by-design endpoint (callback / unsubscribe / webhook by name, or a public flow reading an opaque one-time token) is a review item
  if (HARD_PUBLIC_NAME_RE.test(name) || publicFlow || OPAQUE_TOKEN_INPUT_RE.test(source)) return { kind: 'no-auth', severity: 'info', service, writes, secrets, publicFlow };
  const guest = GUEST_FLOW_NAME_RE.test(name);
  let severity: EdgeAuthVerdict['severity'];
  if (service) severity = writes && !guest ? 'critical' : 'warning';
  else severity = (dbWrites || (upstreamWrite && BODY_RE.test(source))) && !guest ? 'critical' : 'warning';
  return { kind: 'no-auth', severity, service, writes, secrets };
}
