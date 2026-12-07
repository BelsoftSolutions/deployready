/**
 * Verified secret shapes: `hardcoded-secret` is critical only when the literal on the line has the SHAPE of a live credential
 * (provider prefix plus the real length and variety), is not a documented example value, and is not a URL slug / path segment /
 * identifier that happens to start like a key. Everything else the detectors flag at high confidence (a JWT that is not a
 * service-role key, a bearer value, a 40-hex id, a password-less or placeholder connection string, a PEM header with no key body)
 * is still reported, as a warning.
 *
 * Pure over (path, lines). Values are only inspected here, never stored or printed.
 */
import * as fs from 'fs';
import * as path from 'path';
import { jwtPayload } from './detectors';
import { detectionConfidence, scanLine, type SecretSpan } from './scan';
import { isLiveKeyDespiteExampleWord, isPlaceholder } from './placeholder';

export interface ShapeVerdict {
  /** The line holds at least one high-confidence secret span. */
  hadHigh: boolean;
  /** At least one of them has a verified live-credential shape. */
  verified: boolean;
  /** Why nothing was verified (for the finding note). */
  reason?: string;
}

/** Documented example values and obvious stand-ins, wherever they sit in the value. */
const KNOWN_EXAMPLE_RE =
  /EXAMPLE|IOSFODNN7|wJalrXUtnFEMI|K7MDENG|bPxRfiCY|your[-_ ]?(?:key|secret|token|api|password|pass|access)|changeme|change[-_]me|dummy|placeholder|fake|sample|mock|x{6,}|0{10,}|1234567|abcdefgh|test[-_]?(?:key|token|secret)|[-_]here$|redacted|not[-_]?real|lorem|notasecret/i;

/** Passwords nobody uses on a deployed database. */
const WEAK_DB_PASSWORD_RE =
  /^(?:password\d*|pass(?:word|wd)?|pwd|secret|example|changeme|admin(?:istrator)?|root|postgres|user(?:name)?|test(?:ing)?|dev|demo|guest|mysql|mongo|redis|12345\d*|qwerty|letmein|your[-_ ]?\w*|my[-_ ]?\w*(?:pass|pwd)\w*|\w*password\w*|x+|\*+)$/i;
const DB_PLACEHOLDER_PART_RE = /[<>{}[\]%$]|\.\.\.|your|example|placeholder|dummy|fake|changeme|xxx|\*\*\*/i;
const PLACEHOLDER_HOST_RE = /^(?:host(?:name)?|server|domain|db|database|example(?:\.\w+)?|your[-_.]?\w*|<[^>]*>|\[[^\]]*\]|\{[^}]*\}|\$\{?\w+\}?|x+\.\w+)(?::\d+)?$|example\.(?:com|org|net)|\.example$|your[-_]|placeholder/i;

const FIREBASE_CLIENT_CTX_RE = /firebase|authDomain|messagingSenderId|google-?services|GoogleService-Info|NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_/i;
const AI_KEY_CTX_RE = /gemini|generative|palm|vertex|openai|anthropic|secret|private|server/i;

const distinct = (s: string): number => new Set(s).size;
const hasMixed = (s: string): boolean => /[a-z]/.test(s) && /[A-Z]/.test(s) && /\d/.test(s);

/** A key start inside a longer URL slug, path segment, file name or identifier (`/blog/sk-learn-...`, `my-sk-x`, `sk-foo.html`). */
function insideSlugOrPath(line: string, start: number, end: number): boolean {
  const before = start > 0 ? line[start - 1]! : '';
  // `\n-----BEGIN` / `\tAKIA...` inside an escaped string: the backslash escape is a boundary, not a word character.
  const escaped = /\\[nrt]$/.test(line.slice(Math.max(0, start - 2), start));
  if (!escaped && /[\w/\\.@-]/.test(before)) return true;
  const after = line.slice(end, end + 12);
  return /^\/[\w-]|^\.(?:html?|md|csv|png|jpe?g|svg|gif|webp|css|pdf|php|aspx?)\b/i.test(after);
}

/** Lower-case words joined by hyphens: a slug, not a key body. */
const SLUG_BODY_RE = /^[a-z0-9]+(?:-[a-z0-9]+){2,}$/;

function pemBodyLines(lines: string[], i: number): boolean {
  const first = lines[i] ?? '';
  const header = /-----BEGIN (?:[A-Z0-9 ]*)PRIVATE KEY(?: BLOCK)?-----/.exec(first);
  if (!header) return false;
  // One-line form: `"-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----\n"`.
  const rest = first.slice(header.index + header[0].length).replace(/\\r|\\n|\\t|["'`,\s+\\]/g, '');
  const inline = /^([A-Za-z0-9+/=]{64,})/.exec(rest)?.[1];
  if (inline && distinct(inline) >= 12) return true;
  let body = 0;
  let sample = '';
  for (let k = i + 1; k < Math.min(lines.length, i + 8); k++) {
    const t = (lines[k] ?? '').trim().replace(/^[#*/\s]+/, '').replace(/["'`,+\\]+$/g, '').replace(/^["'`]/, '').replace(/\\n$/, '');
    if (/^-----END/.test(t)) break;
    if (/^[A-Za-z0-9+/=]{32,}$/.test(t)) {
      body += t.length;
      sample += t;
    } else if (t !== '' && !/^(?:Proc-Type|DEK-Info)/i.test(t)) break;
  }
  return body >= 64 && distinct(sample) >= 12;
}

function dbUrlVerified(line: string, s: SecretSpan): boolean {
  const pass = s.value;
  if (isPlaceholder(pass) || WEAK_DB_PASSWORD_RE.test(pass) || DB_PLACEHOLDER_PART_RE.test(pass) || pass.length < 6) return false;
  const host = /^@([^\s/:?#'"`<>]{1,200})/.exec(line.slice(s.end))?.[1] ?? '';
  if (host === '' || PLACEHOLDER_HOST_RE.test(host)) return false;
  return true;
}

/** A payload marker that says the key is a stand-in (`ref: "example"`, `iss: "supabase-demo"`, a localhost stack). */
const FAKE_JWT_CLAIM_RE = /example|localhost|local|demo|test|dummy|fake|sample|placeholder|mock|your[-_]/i;

/**
 * A Supabase service_role JWT that could be live: role service_role, a supabase issuer or a project ref, a signature segment, not expired,
 * and no claim that names it a stand-in. Pure classification of the payload; the value is never stored or printed.
 */
export function isLiveServiceRoleJwt(token: string, checkExpiry = true, nowSec = Date.now() / 1000): boolean {
  const p = jwtPayload(token);
  if (!p || p.role !== 'service_role') return false;
  const iss = typeof p.iss === 'string' ? p.iss : '';
  const ref = typeof p.ref === 'string' ? p.ref : '';
  if (!/supabase/i.test(iss) && ref === '') return false;
  if (FAKE_JWT_CLAIM_RE.test(iss) || FAKE_JWT_CLAIM_RE.test(ref)) return false;
  const sig = token.split('.')[2] ?? '';
  if (sig.length < 20 || distinct(sig) < 10) return false;
  if (checkExpiry && typeof p.exp === 'number' && p.exp < nowSec) return false;
  return true;
}

/** Does the line hold a service_role JWT that could be live (see isLiveServiceRoleJwt)? */
export function lineHasLiveServiceRoleJwt(line: string): boolean {
  for (const m of line.matchAll(/\beyJ[\w-]{5,}\.eyJ[\w-]{5,}\.[\w-]{10,}/g)) if (isLiveServiceRoleJwt(m[0])) return true;
  return false;
}

/** Why `s` is not a verified live-credential shape, or null when it is. */
export function verifySpan(relPath: string, lines: string[], i: number, s: SecretSpan): string | null {
  const line = lines[i] ?? '';
  const v = s.value;
  if (KNOWN_EXAMPLE_RE.test(v) && !isLiveKeyDespiteExampleWord(v)) return 'a documented example or placeholder value';
  // A bearer / basic / connection-string value inside a comment describes how auth works (`// Authorization: Bearer <token>`); a provider-shaped key there is still judged below.
  if ((s.kind === 'url-credentials' || (s.kind === 'shape' && (s.id === 'bearer-token' || s.id === 'basic-auth-header' || s.id === 'jwt'))) && /^\s*(?:\/\/|#|\*|\/\*|--|<!--)/.test(line)) return 'a comment that describes authentication';
  if (s.kind === 'url-credentials') return dbUrlVerified(line, s) ? null : 'a connection string whose password or host is a placeholder or a weak default';
  if (s.kind !== 'shape') return null;
  if (insideSlugOrPath(line, s.start, s.end)) return 'text inside a URL slug, path or identifier';
  switch (s.id) {
    case 'anthropic-api-key':
      return v.length >= 7 + 40 && distinct(v) >= 14 ? null : 'too short or too uniform for an Anthropic key';
    case 'openai-api-key': {
      const body = v.replace(/^sk-(?:proj-|svcacct-|admin-|None-)?/, '');
      if (SLUG_BODY_RE.test(body)) return 'a hyphenated lowercase slug';
      return body.length >= 32 && distinct(body) >= 14 ? null : 'too short or too uniform for an OpenAI key';
    }
    case 'github-token':
      return distinct(v.slice(4)) >= 14 ? null : 'too uniform for a GitHub token';
    case 'github-fine-grained-pat':
      return v.length >= 11 + 50 && distinct(v) >= 14 ? null : 'too short for a GitHub fine-grained token';
    case 'gitlab-token':
      return v.length >= 6 + 20 && distinct(v) >= 10 ? null : 'too short for a GitLab token';
    case 'aws-access-key-id':
      return distinct(v.slice(4)) >= 8 ? null : 'too uniform for an AWS access key id';
    case 'aws-secret-access-key':
      return hasMixed(v) && distinct(v) >= 16 ? null : 'not the variety of an AWS secret key';
    case 'google-api-key':
      return FIREBASE_CLIENT_CTX_RE.test(`${relPath} ${lines[i - 1] ?? ''} ${line} ${lines[i + 1] ?? ''}`) && !AI_KEY_CTX_RE.test(`${lines[i - 1] ?? ''} ${line}`.replace(/firebase/gi, ''))
        ? 'a Firebase web key (public by design)'
        : distinct(v) >= 14 ? null : 'too uniform for a Google API key';
    case 'google-oauth-client-secret':
      return v.length >= 6 + 24 && distinct(v) >= 12 ? null : 'too short for a Google OAuth client secret';
    case 'stripe-secret-key':
      if (!/^(?:sk|rk)_live_/.test(v)) return 'a test-mode Stripe key (cannot move money)';
      return v.length >= 8 + 24 && distinct(v.slice(8)) >= 12 ? null : 'too short or too uniform for a live Stripe key';
    case 'stripe-webhook-secret':
      return v.length >= 6 + 32 && distinct(v) >= 12 ? null : 'too short for a Stripe webhook secret';
    case 'slack-token':
      return /^xox[abposre]-/.test(v) && v.length >= 30 && /\d/.test(v) && /[A-Za-z]/.test(v.slice(5)) && distinct(v) >= 12 ? null : 'not the shape of a Slack token';
    case 'slack-app-token':
      return null;
    case 'slack-webhook':
      return /^T[A-Z0-9]{7,}\/B[A-Z0-9]{7,}\/[A-Za-z0-9]{20,}/.test(v) ? null : 'not the shape of a Slack webhook path';
    case 'supabase-secret-key':
      return v.length >= 10 + 20 && distinct(v) >= 12 ? null : 'too short for a Supabase secret key';
    case 'supabase-service-role-jwt': {
      const p = jwtPayload(v);
      if (p?.role !== 'service_role') return 'a JWT whose role is not service_role';
      return isLiveServiceRoleJwt(v, false) ? null : 'a service_role JWT that is unsigned or marked as a stand-in (example / local / test project)';
    }
    case 'private-key':
      return pemBodyLines(lines, i) ? null : 'a private-key header with no key body behind it';
    case 'gcp-service-account-key-id':
      return 'a 40-character hex id on its own is not a secret';
    case 'jwt':
    case 'url-signed-token':
      return 'a JWT whose payload does not say role: service_role';
    case 'bearer-token':
    case 'basic-auth-header':
      return 'a bearer / basic value that is not itself a known credential shape';
    case 'azure-storage-key':
      return v.length >= 60 && distinct(v) >= 16 ? null : 'too short for an Azure storage key';
    case 'azure-shared-access-key':
      return v.length >= 30 && distinct(v) >= 12 ? null : 'too short for an Azure shared access key';
    default:
      // sendgrid, npm, azure AD, SAS signatures, PuTTY keys: the detector's own pattern already pins prefix, length and charset.
      return distinct(v) >= 8 ? null : 'too uniform to be a real credential';
  }
}

/** Does line `i` hold a high-confidence secret span with a verified live-credential shape? */
export function verifySecretLine(relPath: string, lines: string[], i: number): ShapeVerdict {
  const line = lines[i] ?? '';
  const spans = scanLine(line.length > 4000 ? line.slice(0, 4000) : line).filter((s) => s.secret && detectionConfidence(s) === 'high');
  if (spans.length === 0) return { hadHigh: false, verified: true };
  let reason = '';
  for (const s of spans) {
    // A bearer value that is itself a known shape is judged through that shape's own span.
    const why = verifySpan(relPath, lines, i, s);
    if (why === null) {
      // A bearer / jwt span next to another span is only as good as the strongest one.
      return { hadHigh: true, verified: true };
    }
    reason ||= why;
  }
  return { hadHigh: true, verified: false, reason };
}

/** A repository that is itself a scanner / pentest / vulnerability tool: its fixtures hold sample secrets on purpose. */
const SECURITY_TOOL_RE = /scanner|pentest|penetration[- ]test|secret[- ]?(?:detect|scan)|vulnerabilit|\bsast\b|\bdast\b|security[- ]audit/i;

export function isSecurityToolRepo(projectPath: string, docs: string): boolean {
  let head = '';
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(projectPath, 'package.json'), 'utf8')) as { name?: unknown; description?: unknown; keywords?: unknown };
    head = `${String(pkg.name ?? '')} ${String(pkg.description ?? '')} ${Array.isArray(pkg.keywords) ? pkg.keywords.join(' ') : ''}`;
  } catch {
    /* no package.json */
  }
  return SECURITY_TOOL_RE.test(`${head} ${path.basename(projectPath)} ${docs.slice(0, 20000)}`);
}

/** Files of a security tool that hold sample secrets on purpose: fixtures, contract / test cases, payloads, patterns, its own scanner / redactor. */
export const SCANNER_FIXTURE_PATH_RE =
  /(?:^|\/)(?:fixtures?|__fixtures__|cases?|contracts?|samples?|payloads?|corpus|testdata|test-data|patterns?|signatures?|rules|detectors?|mocks?|examples?)(?:\/|$)|(?:^|\/)[^/]*(?:fixture|redact|secret[-_]?scan|scan[-_]?secret|detector|pattern|signature|screen[-_]?cases?|payload)[^/]*\.[A-Za-z]+$|(?:^|\/)(?:secret[-_]?scan\w*|scan\w*)\.[A-Za-z]+$/i;
