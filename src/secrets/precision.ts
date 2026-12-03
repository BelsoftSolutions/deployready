/**
 * Precision filter for the "possible hardcoded secret" tier (a secret-NAMED literal, no known key shape).
 * Real-app review (0.7.1): the false positives were test fixtures, mock / demo passwords, key-prefix constants,
 * placeholder words and low-entropy config. A value is only worth a warning when it looks like a real credential:
 * non-test code, a secret-like name that is not a demo/mock name, and a random-looking literal.
 */
import { isExamplePath, isTestPath } from '../utils/pathContext';
import { detectionConfidence, scanLine, type SecretSpan } from './scan';
import { entropy, isPasswordKey } from './placeholder';

/** Folders and file names that hold sample / demo / stub data rather than deployed code. */
const NON_PROD_PATH_RE = /(?:^|\/)(?:mocks?|__mocks__|fixtures?|__fixtures__|demos?|examples?|samples?|stubs?|seeds?|storybook|stories|playground|sandbox)(?:\/|$)|(?:^|\/)\.github\/(?:workflows|actions)\/|(?:^|\/)(?:[^/]*[._-])?(?:mock|mocks|fixture|fixtures|demo|stub|seed|seeds)(?:[._-][^/]*)?\.[a-z]+$|(?:^|\/)(?:test|spec)[-_.][^/]*\.[a-z]+$|(?:^|\/)[^/]+[._-](?:tests?|spec)\.[cm]?[jt]sx?$|(?:^|\/)[a-z]*(?:Example|Sample|Demo|Mock|Fixture|Dummy)[A-Za-z]*\.[a-z]+$|(?:^|\/)(?:example|sample|dummy)[A-Z][^/]*\.[a-z]+$/i;
/** Variable names that say the value is made up. */
const NON_PROD_KEY_RE = /(?:^|[_.-]|(?<=[a-z0-9]))(?:demo|mock|fake|dummy|sample|example|test|testing|placeholder|stub|fixture)(?:[_.-]|(?=[A-Z])|$)/i;
/** Words that mean the value is a placeholder, wherever they sit in it. */
const PLACEHOLDER_WORD_RE = /your[-_ ]|example|placeholder|dummy|fake|sample|replace[-_ ]|change[-_ ]?me|insert[-_ ]|lorem|redacted|xxxx|todo|not[-_ ]?(?:a[-_ ])?real|ci[-_ ]only|demo|mock/i;
/** Tokens meant to be embedded in a page: review / chat / booking widgets, storefront and publishable keys. They identify the site to a third party, they do not authorise the owner. */
const PUBLIC_WIDGET_NAME_RE = /(?:widget|embed|publishable|storefront|public|site|review|reviews|trustpilot|judgeme|yotpo|stamped|loox)[_.-]?(?:\w{0,12}[_.-])?(?:token|key|id)$/i;
/** Names that hold a name / prefix / header / storage key, not a credential (`TOKEN_KEY = 'app.token'`, `KEY_PREFIX`). */
const NAME_OF_KEY_RE = /(?:prefix|suffix|header|cookie_?name|storage_?key|query_?key|cache_?key|token_?key|session_?key|redis_?key|env(?:_?var)?|hash)$/i;
/** Values that are identifiers, header names, hashes or public keys rather than secrets. */
const IDENTIFIER_VALUE_RE = /^[a-z][\w]*(?:\.[A-Za-z][\w]*)+$|^[A-Z][A-Za-z0-9]*(?:-[A-Za-z0-9]+)+$|^__\w+__$|[:_.-]$|^[?&]|^\$(?:2[aby]|argon2|pbkdf2|scrypt)\$|(?:^|[?&=])(?:pk|pub)_[A-Za-z0-9]|^[A-Z]{2,}[:_-]/;
/**
 * Values that name something instead of being a secret: an npm script / task name (`build:prod`, `npm run seed`), a file path or file name,
 * a kebab / snake identifier (`reset-password-token`, `session_cookie`) or an environment variable name (`SUPABASE_SERVICE_ROLE_KEY`).
 */
const NAME_VALUE_RE = /^(?:(?:npm|pnpm|yarn|bun|npx|node)\s+\S[\w :.\/-]*)$|^[a-z][a-z0-9]*(?:[-_:.][a-z]+)+$|^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$|^(?:\.{0,2}\/)?[\w@.-]+(?:\/[\w@.-]+)*\.[A-Za-z]{1,5}$|^(?:\.{1,2}\/|\/)[\w@.\-/]+$/;
/** `sk_`, `sk_live_`, `pk-test-`, `Bearer `: the start of a key, not a key. */
const PREFIX_ONLY_RE = /^(?:[A-Za-z]{1,8}[_-]){1,3}$|^(?:Bearer|Basic|Token)\s*$/;

/** `test-anchor-secret-…` in test code is a fixture (outside test code a test- prefix proves nothing). */
const TEST_WORD_RE = /(?:^|[-_ .])test(?:[-_ .]|$)/i;

/** `IResetPasswordData`, `AuthSession`, `LoginCredentials`: a CamelCase identifier made of whole words (an import / rename map value), not a random token. */
export function isWordIdentifier(v: string): boolean {
  if (!/^[A-Za-z]+$/.test(v) || !/[a-z]/.test(v)) return false;
  const tokens = v.match(/[A-Z]?[a-z]+|[A-Z]+(?![a-z])/g) ?? [];
  if (tokens.join('') !== v || tokens.length < 2) return false;
  if (tokens.filter((t) => t.length === 1).length > 1) return false;
  return v.length / tokens.length >= 3.3;
}

export function isNonProdPath(relPath: string): boolean {
  const p = relPath.replace(/\\/g, '/');
  return isTestPath(p) || isExamplePath(p) || NON_PROD_PATH_RE.test(p);
}

/** Does this secret-named literal look like a real credential? (kv spans only; other span kinds always pass.) */
export function looksLikeRealSecret(s: SecretSpan): boolean {
  const v = s.value.trim();
  if (s.kind === 'query') return !/^(?:pk|pub)_/.test(v); // publishable keys are public by design
  if (s.kind !== 'kv') return true;
  const key = (s.key ?? '').replace(/^["'`$@]+|["'`]+$/g, '');
  if (NON_PROD_KEY_RE.test(key) || NAME_OF_KEY_RE.test(key)) return false;
  if (PUBLIC_WIDGET_NAME_RE.test(key) && !/secret|private|service|admin|password/i.test(key)) return false;
  if (PLACEHOLDER_WORD_RE.test(v) || IDENTIFIER_VALUE_RE.test(v)) return false;
  if (/\)\s*\[|\]\s*\?\.|\?\.|=>|&&|\|\|/.test(v)) return false; // a code fragment caught between two quotes, not a literal
  if (PREFIX_ONLY_RE.test(v)) return false;
  if (NAME_VALUE_RE.test(v)) return false;
  // A sentence next to a secret-named key (`'API_SECRET': 'Required if SYNC=true'`): a description or hint, not a value.
  if (/^(?:[A-Za-z][\w'.,=-]*\s+){2,}\S+$/.test(v) && /\b(?:if|the|to|for|is|are|when|set|use|required|optional|your|must|see|only|not|will|can|enter|add)\b/i.test(v)) return false;
  if (isWordIdentifier(v) && !/^(?:password|passwd|pwd|pass|secret|token|api_?key|auth_?token)$/i.test(key)) return false; // a rename map, unless the key is the plain credential name
  if (v.length < 8) return false;
  if (/^[a-z][a-z _-]*$/.test(v)) return false; // lowercase words (`my-session-cookie`) are names, not keys
  // Human-chosen passwords are less random than generated tokens: a lower bar for password-type names.
  const password = isPasswordKey(key);
  if (new Set(v).size < (password ? 5 : 6)) return false;
  return entropy(v) >= (password ? 2.5 : 3);
}

/** A long, random-looking literal: worth a note even in test / demo code, because real keys get pasted there too. */
function looksGenerated(v: string): boolean {
  return v.length >= 24 && entropy(v) >= 4 && /[A-Za-z]/.test(v) && /\d/.test(v);
}

export interface RealSecretLine {
  spans: SecretSpan[];
  /** The literals sit in test / demo / example code: report at most as info. */
  nonProd: boolean;
}

/** The secret-named literals on one line that are worth reporting (none: drop the finding). */
export function realLowSecretSpans(relPath: string, line: string): RealSecretLine {
  const nonProd = isNonProdPath(relPath);
  const spans = scanLine(line).filter((s) => detectionConfidence(s) === 'low' && looksLikeRealSecret(s) && (!nonProd || (s.kind === 'kv' && looksGenerated(s.value.trim()) && !TEST_WORD_RE.test(s.value))));
  return { spans, nonProd };
}
