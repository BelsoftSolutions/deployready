/**
 * Static security rule definitions. Each rule is a bounded, single-line regex
 * mapped to OWASP Top 10 (2025) and CWE. These encode the exact failure modes
 * research shows AI-generated code produces most: secrets, XSS, injection,
 * permissive CORS, weak crypto, and log injection.
 *
 * Rules are language-scoped via `exts` so JS patterns don't fire on Python and
 * vice-versa. Rules with no `exts` apply to every file.
 *
 * Keep every pattern anchored/bounded — no nested quantifiers — to avoid ReDoS,
 * since we run them over untrusted source files.
 */
import { classifySinkValue } from './xssSource';
import { allInterpolationsLiteralBacked, callArgsAreConstant, interpolationsOf } from './literalGuards';
import { isTestishFileName } from '../utils/fixtureNames';
import { allHolesEnvOrConstant, allHolesShellQuoted, allSqlHolesTrusted, isNonShellExec, isReturnedSqlBuilder } from './sqlTrust';
import type { Category, Severity } from '../types';
import type { CodeContext, TextSpan } from './codeContext';
import { isScriptPath, isTestPath } from '../utils/pathContext';

/** What a rule's `skip` / `refine` sees about one regex match. */
export interface RuleContext {
  relPath: string;
  /** The whole file. */
  source: string;
  /** The matching line (without the trailing newline). */
  line: string;
  /** The matched text, its column in the line and its 1-based line number. */
  match: string;
  index: number;
  lineNo: number;
  /** Absolute offset of the match start in `source`. */
  offset: number;
  /** Parsed text/code map for JS-family files; null for other files or when parsing failed. */
  cc: CodeContext | null;
  /** The innermost string / template text / JSX text run holding the match start; null when it is code (or `cc` is null). */
  span: TextSpan | null;
}

/** A rule may replace its severity, title or recommendation for one hit (or drop the hit). */
export interface RuleRefinement {
  skip?: boolean;
  severity?: Severity;
  title?: string;
  recommendation?: string;
  /** The refinement proved the sink is reached by request data unsanitized: keep critical past the proven-only tier. */
  proven?: boolean;
}

/**
 * MD5 / SHA-1 are mostly used for ids, cache keys and dedupe (fine). A warning only when the surrounding lines are about
 * passwords, tokens or signatures; the HaveIBeenPwned range API requires SHA-1 and is skipped.
 */
const WEAK_HASH_SECURITY_RE = /passw|passwd|\bpwd\b|secret|token|signature|\bsign(?:ed|ing)?\b|hmac|credential|\botp\b|\bauth/i;
/** The hash is for deduplication, caching, ETags or fingerprints, not for a secret. */
const WEAK_HASH_BENIGN_RE = /dedup|cache|etag|fingerprint|checksum|content[_-]?hash|cache[_-]?key/i;
const WEAK_HASH_STRONG_SECURITY_RE = /passw|passwd|\bpwd\b|secret|signature|hmac|credential|\botp\b/i;
function refineWeakHash({ source, lineNo, relPath }: RuleContext): RuleRefinement | undefined {
  const lines = source.split('\n');
  const near = (k: number): string => lines.slice(Math.max(0, lineNo - 1 - k), lineNo + k).join('\n');
  if (/pwned|hibp/i.test(near(5))) return { skip: true };
  if (/usedforsecurity\s*=\s*False/.test(near(1))) return { skip: true };
  const info = { severity: 'info' as const, title: 'MD5/SHA-1 hash (fine for ids and cache keys, not for passwords or signatures)' };
  const around = near(2);
  if ((WEAK_HASH_BENIGN_RE.test(around) || WEAK_HASH_BENIGN_RE.test(relPath)) && !WEAK_HASH_STRONG_SECURITY_RE.test(around)) return info;
  if (!WEAK_HASH_SECURITY_RE.test(around)) return info;
  return undefined;
}

/** Supabase CLI / Lovable generated database types. */
const SUPABASE_TYPES_FILE_RE = /(?:^|\/)(?:(?:database|supabase|db)[.-]types?|types\/(?:database|supabase))\.ts$|(?:^|\/)integrations\/supabase\/types\.ts$/i;
/** A path that only runs on a server: a `server` directory or app, or a `*.server.ts` / `server.ts` module. */
const SERVER_PATH_RE = /(?:^|\/)(?:[\w-]*-)?server(?:-[\w-]*)?\/|(?:^|\/|\.)server\.[cm]?[jt]s$/i;

export interface LineRule {
  rule: string;
  title: string;
  severity: Severity;
  category: Category;
  /** The detection pattern. `null` disables the rule (kept for provenance). */
  re: RegExp | null;
  /** File extensions this rule applies to. Omit to apply to all files. */
  exts?: string[];
  owasp?: string;
  cwe?: string;
  recommendation: string;
  /** If set, the matching line is treated as evidence (will be redacted). */
  evidence?: boolean;
  /**
   * Evaluate before generic secret detection and suppress it for the line, so a
   * more specific finding replaces the generic "hardcoded secret" one.
   */
  beforeSecrets?: boolean;
  /**
   * Where a match may start in a JS-family file. `'code'` (default): a match that starts inside a string literal,
   * template-literal text or JSX text is documentation or prose, so it is dropped. `'any'`: the rule looks inside
   * strings on purpose (its `skip` decides). Other languages, and JS files that fail to parse, are unaffected.
   */
  context?: 'code' | 'any';
  /** Suppress a regex hit using context the single-line pattern cannot see (whole file, path, text vs code). */
  skip?: (ctx: RuleContext) => boolean;
  /** Adjust (or drop) a hit that survived `skip`: severity by what reaches the sink, and so on. */
  refine?: (ctx: RuleContext) => RuleRefinement | undefined;
}

/** True when a module can only run on the server (never bundled for the browser). */
export function isServerOnlyModule(relPath: string, source: string): boolean {
  if (/^\s*(?:['"]use client['"]|['"]use client['"];)/m.test(source)) return false;
  if (/\bimport\s+['"]server-only['"]|\brequire\(\s*['"]server-only['"]\s*\)/.test(source)) return true;
  if (/\.py$/i.test(relPath)) return true;
  return (
    /(^|\/)(?:pages\/api|app\/api|supabase\/functions|server|scripts|backend)\//.test(relPath) ||
    /(?:^|\/)(?:route|middleware)\.[jt]sx?$|\.server\.[jt]sx?$/.test(relPath)
  );
}

/** `release.mjs`, `build.cjs` at the repository root, or a CI / tooling helper folder: run by a maintainer, not by a visitor. */
const ROOT_SCRIPT_RE = /^[\w.-]+\.(?:mjs|cjs)$|(?:^|\/)(?:\.github|ci|tools|tooling|release|bin)\/[^]*\.(?:mjs|cjs|js)$/;
/** Text that shows the value comes from an incoming request. */
const REQUEST_DATA_RE = /\b(?:req|request|ctx|event)\.(?:body|query|params|headers|cookies|url)\b|\bsearchParams\b|\bformData\b/;

const JS_FAMILY_RE = /\.[cm]?[jt]sx?$/i;
const JS = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'];
const PY = ['.py'];

/** Mock / dev / fixture servers: not deployed, so `*` there is convenience. */
const CORS_DEV_PATH_RE = /(?:^|\/)(?:mocks?|mock-[\w-]+|[\w-]+-mock|dev-server|devserver|playground|sandbox|stubs?)\/|(?:^|[\/.-])(?:mock|dev|stub)[-.]?(?:server|api)\.[cm]?[jt]s$|(?:^|\/)(?:vite|webpack|next|vue|rollup)\.config\.[cm]?[jt]s$/i;
/** `*` next to credentials (the header or the cors package option). */
const CORS_CREDENTIALS_RE = /Access-Control-Allow-Credentials|\bcredentials\s*:\s*true\b|\bwithCredentials\b/i;
/** The API authenticates with a cookie or a server session, which a stranger's page could ride on. */
/** A comment or value saying credentials are NOT sent with this wildcard branch. */
const CORS_NO_CREDENTIALS_RE = /\b(?:never|without|no)\s+(?:with\s+)?credentials\b|Allow-Credentials['"]?\s*[:,]\s*['"]?false/i;
const CORS_COOKIE_AUTH_RE = /\b(?:req|request)\.cookies\b|\bres\.cookie\s*\(|\bcookies\s*\(\s*\)|express-session|cookie-session|cookie-parser|getServerSession|\bset-cookie\b|\biron-session\b|\bpassport\.session\b/i;


/** Names that are public by design even with a NEXT_PUBLIC_/VITE_ prefix (checked after the prefix). */
const PUBLIC_BY_DESIGN_RE = /PUBLISHABLE|ANON_KEY|PUBLIC_KEY|SITE_KEY|_HASH(?:ED)?$|^HASH(?:ED)?_|CLIENT_ID|MEASUREMENT_ID|(?:^|_)GA_ID|GTM_ID|POSTHOG_KEY|SENTRY_DSN|MAPBOX_TOKEN|USERBACK_(?:ACCESS_)?TOKEN/;
const CLIENT_PREFIX_RE = /^(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_/;

/** Paths that never ship to a browser even when they hold no `server` segment: edge/cron/worker/migration code and CLIs. */
const NON_BROWSER_PATH_RE = /(?:^|\/)(?:supabase\/functions|netlify\/functions|workers?|cron|jobs?|migrations?|seeds?|cli|bin)\//i;
/** Files that only read env names into a validator (t3 `createEnv`, zod / envalid / envsafe schemas): they name the variable, they do not use the key. */
function isEnvValidationFile(relPath: string, source: string): boolean {
  if (/(?:^|\/)(?:env|environment|config|constants?)(?:\.[\w-]+)*\.[cm]?[jt]s$/i.test(relPath) && /\b(?:z\.|createEnv\s*\(|cleanEnv\s*\(|envsafe\s*\(|Joi\.|process\.env|Deno\.env)/.test(source)) return true;
  return /\bcreateEnv\s*\(|\bcleanEnv\s*\(|\benvsafe\s*\(/.test(source);
}
/** Code a browser bundle can contain: a 'use client' file, or a module that talks to the DOM / reads `import.meta.env`. */
function isBrowserModule(relPath: string, source: string): boolean {
  if (/^\s*['"]use client['"]/m.test(source)) return true;
  if (/\bimport\.meta\.env\b|\bwindow\.|\bdocument\.|\blocalStorage\b/.test(source)) return true;
  return /\.[jt]sx$/i.test(relPath) && /\bfrom\s+['"]react['"]/.test(source) && !/\bimport\s+['"]server-only['"]/.test(source) && /(?:^|\/)(?:components|hooks|views|src\/(?:pages|App))/.test(relPath);
}

/** A local CLI / maintenance script: shebang or process.argv, no browser globals, no React / use-client, not a UI module. Never shipped to a browser. */
function isCliScript(relPath: string, source: string): boolean {
  if (!/\.[cm]?[jt]s$/i.test(relPath)) return false;
  if (!/^#!.*\b(?:node|deno|bun|tsx|ts-node)\b/.test(source) && !/\bprocess\.argv\b|\bDeno\.args\b|\bBun\.argv\b/.test(source)) return false;
  if (/^\s*['"]use client['"]|\bwindow\.|\bdocument\.|\blocalStorage\b|\bimport\.meta\.env\b|from\s+['"]react['"]/m.test(source)) return false;
  // the key is read from the environment, not written in the file
  return !/\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\.|\bsb_secret_[A-Za-z0-9]/.test(source);
}

const CLIENT_SERVICE_ROLE_RE = /\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*SERVICE_ROLE/;

/** True when the match sits in prose (JSX text, or a string/template whose text contains whitespace). */
/** The match sits in a `//` or block-comment line (commented-out code). */
function isCommentedAt(line: string, index: number): boolean {
  const t = line.trim();
  if (/^(?:\/\/|\/\*|\*|#)/.test(t)) return true;
  const c = line.indexOf('//');
  return c >= 0 && c < index && !/['"`:]\s*$/.test(line.slice(0, c));
}

/** A type declaration of the variable (`readonly VITE_X: string`, `declare` / `.d.ts`), not a use of it. */
function isTypeOnlyDeclaration(relPath: string, line: string): boolean {
  if (/\.d\.[cm]?ts$/i.test(relPath)) return true;
  return /^\s*(?:readonly\s+)?[A-Z][A-Z0-9_]*\??\s*:\s*(?:string|number|boolean|any|unknown|undefined)\b[\s;,|]*$/.test(line);
}

/** Within a few lines after a development-only condition (`import.meta.env.DEV`, `NODE_ENV !== 'production'`, `__DEV__`). */
function underDevGuard(source: string, offset: number): boolean {
  const before = source.slice(Math.max(0, offset - 700), offset).split('\n').slice(-9);
  return before.some(
    (l) =>
      /\bif\b|\?|&&/.test(l) &&
      /\bimport\.meta\.env\.DEV\b|\b__DEV__\b|NODE_ENV\s*===?\s*['"](?:development|dev|test)['"]|NODE_ENV\s*!==?\s*['"]production['"]|\bisDev(?:elopment)?\b/.test(l) &&
      !/NODE_ENV\s*===?\s*['"]production['"]/.test(l),
  );
}

function isProseText(span: TextSpan | null): boolean {
  if (!span) return false;
  return span.kind === 'jsx' || /\s/.test(span.text.trim());
}

/**
 * JS/TS SQL hit: only real injection when the string that holds the SQL is a template with a real `${}` on
 * the statement's line, or is concatenated (`'...' + id`) with a non-literal. Text in JSX, escaped `\${}` in a
 * documentation template and `'...' + '...'` are not.
 */
function sqlStringIsBuilt(c: RuleContext): boolean {
  const cc = c.cc;
  if (!cc) return true;
  const kw = new RegExp(SQL_SHAPE, 'i').exec(c.match);
  const col = c.index + (kw ? kw.index : 0);
  const span = cc.textAt(c.lineNo, col);
  if (!span) return true; // not text as far as the parser can tell (fragment, odd file): keep the old behaviour
  if (span.kind === 'jsx') return false;
  if (span.concatenatedWithNonLiteral) return true;
  if (span.kind === 'string') return false;
  // sql`... ${x}` (postgres.js, Neon, @vercel/postgres, Drizzle, Slonik, Prisma.sql / $queryRaw): the tag receives the
  // values separately and binds them as parameters. String.raw is plain text, so it does not count.
  if (span.tag !== undefined && !/^String\.raw$/.test(span.tag)) return false;
  const from = cc.offsetOf(c.lineNo, col);
  const lineEnd = cc.offsetOf(c.lineNo, c.line.length);
  return span.expressionStarts.some((e) => e > from && e <= lineEnd);
}

const SQL_CALL_BEFORE_RE =
  /(?:\.(?:query|execute|exec|raw|run|unsafe|sql)\s*(?:<[^>;\n]{0,60}>)?\(\s*|\bsql\s*|\b\w*(?:sql|query|statement|migration)\w*\s*[:=]\s*)$/i;

/** True when the matched text is inside a string/template that is SQL handed to a database call or SQL-named variable. */
function isSqlCallText(c: RuleContext): boolean {
  const span = c.span;
  if (!span || span.kind === 'jsx') return false;
  return SQL_CALL_BEFORE_RE.test(c.source.slice(Math.max(0, span.literalStart - 80), span.literalStart));
}

const SANITIZER_CALL_RE = /^(?:[\w$]+\.)*_*(?:sanitize\w*|escape\w*|esc[A-Z_]\w*|esc|(?:html|attr|text)(?:Esc|Escape)\w*|xss|filterXSS)\s*\(/;
/** Request-like source names only (used when the value's code part could not be separated from its markup text). */
const STRICT_REQUESTISH_RE = /\b(?:req|request)\.|\blocation\b|document\.url/i;
/**
 * Names that carry request / URL / cross-window data into the page: `req.query.x`, `location.hash`, `document.referrer`, `searchParams`,
 * a bare `params` handler argument, `router.query`, `event.data`. A plain `body`, `message`, `input` or `d.query` is a variable name, not proof of a source.
 */
const REQUESTISH_RE = /\b(?:req|request|ctx)\.(?:query|params|body|headers|cookies|url|originalUrl)\b|\b(?:req|request)\.|\blocation\b|document\.(?:url|referrer|cookie|documenturi|baseuri)|\bwindow\.name\b|\bsearchParams\b|\buseSearchParams\b|\bURLSearchParams\b|\brouter\.(?:query|asPath)\b|(?<![.\w$])params\b|\b(?:event|evt|ev|e|msg|message)\.data\b|\bformData\b|\b(?:message|msg|m)s?\.(?:content|text|html|body)\b|\buserInput\b|(?<![.\w$])input\b/i;

/** Index just past the `)` that closes the `(` at `open`, or -1. Strings are skipped. */
function closeParen(s: string, open: number): number {
  let depth = 0;
  let quote = '';
  for (let i = open; i < s.length; i++) {
    const ch = s[i]!;
    if (quote) {
      if (ch === '\\') i++;
      else if (ch === quote) quote = '';
    } else if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '(') depth++;
    else if (ch === ')' && --depth === 0) return i + 1;
  }
  return -1;
}

/** Read the expression that starts at `from`: up to a depth-0 `,` `;` `)` `}` `]` or a line end that is not mid-expression. */
function readExpression(source: string, from: number): string {
  // A template literal can be a whole page of static HTML (a privacy policy): read it to its end.
  const end = Math.min(source.length, from + (source[from] === '`' ? 1_000_000 : 8000));
  let depth = 0;
  let quote = '';
  let i = from;
  for (; i < end; i++) {
    const ch = source[i]!;
    if (quote) {
      if (ch === '\\') i++;
      else if (ch === quote) quote = '';
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (depth === 0) break;
      depth--;
    } else if (depth === 0 && (ch === ',' || ch === ';')) break;
    else if (depth === 0 && ch === '\n') {
      const before = source.slice(from, i).trimEnd();
      const next = /^\s*(\S)/.exec(source.slice(i, i + 80))?.[1] ?? '';
      if (before && !/[+\-*/?:&|=.<>(]$/.test(before) && !/^[.+?:&|)\]}*/<>]/.test(next)) break;
    }
  }
  return source.slice(from, i).trim();
}

/**
 * What the value is made of (xssSource): constants and sanitized values are no finding, the visitor's own typing is
 * self-XSS (info), a `<style>` tag is not a script sink, JSON-LD from non-input data is a hardening note.
 * undefined when the file could not be analysed or the value is external (the text-based rules above decide).
 */
function bySource(c: RuleContext, valueFrom: number, len: number, requestish: boolean): RuleRefinement | undefined {
  const info = classifySinkValue(c.relPath, c.source, valueFrom, len);
  if (!info) return undefined;
  if (info.source === 'static') {
    if (!info.component) return { skip: true };
    return {
      severity: 'info',
      title: 'HTML sink fed by a component rendered to a string',
      recommendation: 'React escapes the values it renders, but a component of your own can still emit raw HTML or a `javascript:` link. Check what it renders, or sanitize the string before assigning it.',
    };
  }
  if (info.element === 'style') return requestish ? { severity: 'info', title: 'Style tag fed by request-like input (CSS injection only)' } : { skip: true };
  if (info.source === 'self') {
    return {
      severity: 'info',
      title: "HTML sink fed by the visitor's own input (self-XSS)",
      recommendation: 'The value comes from what this visitor typed on this page and is shown only to them, so it is not exploitable on its own. Prefer textContent or escaped rendering anyway, and never store it and show it to other users.',
    };
  }
  if (info.jsonLd && !requestish) {
    return {
      severity: 'info',
      title: 'JSON serialized into an HTML sink (JSON-LD)',
      recommendation: "If this data can contain user-provided content, escape `<` so a \"</script>\" inside it cannot break out, e.g. JSON.stringify(data).replace(/</g, '\\u003c'). Static JSON-LD you control is fine.",
    };
  }
  return undefined;
}

const SAFE_RENDERER_RE = /\.codeToHtml\s*\(|\bcodeToHtml\s*\(|\bhljs\.highlight(?:Auto)?\s*\([^]*\)\.value\b|\bhighlight(?:Auto)?\s*\([^]*\)\.value\b|\bPrism\.highlight\s*\(/;
/** `const name = \`...\`` / `tag\`...\`` / "..." in this file whose text holds no `${` interpolation. */
function declaredStaticText(source: string, name: string): boolean {
  const m = new RegExp(`\\b(?:const|let|var)\\s+${name.replace(/\$/g, '\\$')}\\s*(?::[^=\\n]+)?=\\s*(?:[A-Za-z_$][\\w$.]*)?(\`(?:[^\`\\\\]|\\\\.)*\`|"(?:[^"\\\\\\n]|\\\\.)*"|'(?:[^'\\\\\\n]|\\\\.)*')`).exec(source);
  if (!m || m[1]!.includes('${')) return false;
  // Never reassigned elsewhere in the file.
  return (source.match(new RegExp(`(?<![\\w$.])${name.replace(/\$/g, '\\$')}\\s*=(?!=)`, 'g')) ?? []).length === 1;
}

const ESCAPED_LT_RE = /\.replace\s*\(\s*\/<|u003c/i;

/** Backup / scratch copies of a file (`x.backup.js`, `x-test.js`, `backup/x.js`): not what ships, the live file is reported instead. */
const COPY_PATH_RE = /(?:^|\/)(?:backups?|bak|old|_old)\/|[.\-_](?:backup|bak|orig|old)(?:\.[\w-]+)?\.[cm]?[jt]sx?$|[-_]test\.[cm]?[jt]sx?$/i;

/**
 * A direct read of HTTP request input in the text: `req.query.x`, `req.body`, `request.args`, `searchParams.get(…)`, …
 * Stricter than REQUESTISH_RE (no bare `params` / `input`): used to promote injection findings to a proven critical, where the
 * untrusted value reaches the sink on the very same line.
 */
const DIRECT_REQUEST_INPUT_RE =
  /\b(?:req|request|ctx|ctx\.request)\.(?:query|body|params|headers|cookies)\b|\brequest\.(?:args|form|values|json|data|GET|POST|get_json|query_params|path_params)\b|\bsearchParams\.get\s*\(|\bc\.req\.(?:query|param|json)\s*\(/;

export function hasDirectRequestInput(text: string): boolean {
  return DIRECT_REQUEST_INPUT_RE.test(text);
}

/** Proven critical for an injection sink fed straight from the request (0.8.1: these were capped at warning, so the verdict said READY). */
function provenInjection(title: string): RuleRefinement {
  return { severity: 'critical', proven: true, title };
}

function requestish(x: string): boolean {
  const code = dynamicCode(x);
  return code === null ? STRICT_REQUESTISH_RE.test(x) : REQUESTISH_RE.test(code);
}

/** Severity of an HTML sink by what is assigned to it; a backup / test copy of a file is at most info. */
function xssRefinement(c: RuleContext): RuleRefinement | undefined {
  const r = xssRefinementInner(c);
  if ((!r || (!r.skip && r.severity !== 'info')) && isBundledAssetFile(c.relPath, c.source, true)) {
    return { ...(r ?? {}), severity: 'info', title: 'HTML sink inside a minified or vendored bundle (third-party library code, not your own call)' };
  }
  if (r && !r.skip && COPY_PATH_RE.test(c.relPath.replace(/\\/g, '/')) && r.severity !== 'info') {
    return { ...r, severity: 'info', title: 'HTML sink in a backup / test copy of a file (not shipped; the live file is checked separately)' };
  }
  return r;
}

function xssRefinementInner(c: RuleContext): RuleRefinement | undefined {
  const after = c.offset + c.match.length;
  const rest = c.source.slice(after, after + 80);
  let valueFrom: number;
  if (c.match === 'document.write') {
    const m = /^\s*\(\s*/.exec(rest);
    if (!m) return { skip: true };
    valueFrom = after + m[0].length;
  } else if (c.match === 'dangerouslySetInnerHTML') {
    const m = /^\s*[=:]\s*\{?\s*\{?\s*(?:__html\s*:\s*)?/.exec(rest);
    if (!m) return { skip: true }; // a type, a prop name in a signature, ...
    valueFrom = after + m[0].length;
    if (!/__html/.test(m[0])) return bySource(c, valueFrom, 1200, false) ?? xssWarning(); // dangerouslySetInnerHTML={markup}: the object is built elsewhere
  } else {
    // innerHTML / outerHTML: only a write is a sink; reading the property is harmless.
    const m = /^\s*(?:\+?=(?!=)|:)\s*/.exec(rest);
    if (!m) return { skip: true };
    valueFrom = after + m[0].length;
  }
  let x = readExpression(c.source, valueFrom);
  x = x.replace(/\s+as\s+[\w.<>[\]| ]+$/, '').replace(/!$/, '').trim();
  if (x === '') return xssWarning();
  if (/^(["'])(?:\\.|(?!\1)[^\\\n])*\1$/.test(x)) return { skip: true };
  if (/^`(?:[^`\\$]|\\.|\$(?!\{))*`$/.test(x)) return { skip: true };
  if (/^[A-Z][A-Z0-9_]*$/.test(x)) return { skip: true };
  if (SANITIZER_CALL_RE.test(x) && closeParen(x, x.indexOf('(')) === x.length) return { skip: true };
  // Syntax highlighters escape their input (Shiki codeToHtml, highlight.js `.value`, Prism.highlight).
  if (SAFE_RENDERER_RE.test(x)) return { skip: true };
  // A constant declared in this file as a plain template / string with no interpolation (a static inline theme script).
  if (/^[A-Za-z_$][\w$]*$/.test(x) && declaredStaticText(c.source, x)) return { skip: true };
  // Markup assembled from literals and `el.dataset.x` / `data-*` attributes in a plain static script: the attributes were written by the
  // server template, which escapes them (Django / Jinja autoescape), so reading them back is not a new source of markup.
  if (/(?:^|\/)(?:static|staticfiles|assets|public|js)\/(?:.*\/)?[^/]+\.js$/i.test(c.relPath) && /\.dataset\.\w+|getAttribute\(\s*['"]data-/.test(x)) {
    const rest = x
      .replace(/(["'])(?:\\.|(?!\1)[^\\\n])*\1/g, ' ')
      .replace(/[\w$.]+\.dataset\.\w+/g, ' ')
      .replace(/[\w$.]+\.getAttribute\(\s*['"]data-[\w-]+['"]\s*\)/g, ' ')
      .replace(/[\s+()]/g, '');
    if (rest === '') return { skip: true };
  }
  const bySrc = bySource(c, valueFrom, x.length, requestish(x));
  if (bySrc) return bySrc;
  // A variable holding markup that this file builds itself with its own HTML-escape helper (`const esc = s => s.replace(/[&<>"']/g, ...)`, used on the interpolated values).
  if (/^[A-Za-z_$][\w$]*$/.test(x)) {
    const helper = localEscapeHelper(c.source);
    if (helper) return { severity: 'info', title: `HTML sink fed by markup built with this file's escape helper (${helper})`, recommendation: 'Every interpolated value must go through the helper; keep it that way when you add fields.' };
  }
  if (/^JSON\.stringify\s*\(/.test(x)) {
    if (ESCAPED_LT_RE.test(x)) return { skip: true };
    return {
      severity: 'info',
      title: 'JSON serialized into an HTML sink (JSON-LD)',
      recommendation:
        "If this data can contain user-provided content, escape `<` so a \"</script>\" inside it cannot break out, e.g. JSON.stringify(data).replace(/</g, '\\u003c'). Static JSON-LD you control is fine.",
    };
  }
  const code = dynamicCode(x);
  if (code !== null && !/[a-z_$]/.test(code)) return { skip: true }; // only literals, constants, sanitized values, dates
  if (requestish(x)) return { severity: 'critical', proven: true };
  return xssWarning();
}

/** Name of an HTML-escape helper defined in this file (its body maps `&` and `<` to entities) and called at least twice, or undefined. */
function localEscapeHelper(source: string): string | undefined {
  const re = /\b(?:const|let|function)\s+([A-Za-z_$][\w$]*)\s*(?:=|\()[^\n]{0,200}/g;
  for (const m of source.matchAll(re)) {
    const name = m[1]!;
    if (!/esc|sanit|encode|safe/i.test(name)) continue;
    const body = source.slice(m.index!, m.index! + 400);
    if (!/&amp;|&lt;|&#x?\d+;/.test(body) || !/replace/.test(body)) continue;
    const calls = source.match(new RegExp(`(?<![\\w$.])${name.replace(/\$/g, '\\$')}\\s*\\(`, 'g')) ?? [];
    if (calls.length >= 2) return name;
  }
  return undefined;
}

const SANITIZER_ANY_RE = /(?:[\w$]+\.)*_*(?:sanitize\w*|escapeHtml|escapeHTML|escapeXml|escapeText|escape|esc|escHtml|escHTML|htmlEscape|xss|filterXSS|encodeURIComponent)\s*\(/g;
const HARMLESS_CODE_RE = /new\s+Date\s*\([^()]*\)(?:\.\w+\(\))*|(?<![.\w$])[A-Z][A-Z0-9_]*\b|\b\d+(?:\.\d+)?\b|\btrue\b|\bfalse\b|\bnull\b/g;

/**
 * The code parts of an HTML-sink value, with string / template text removed and sanitizer calls blanked:
 * `'<p class="error-message">' + escapeHtml(e.message)` has no code left, `\`<b>${name}</b>\`` leaves `name`.
 * null when the value cannot be split safely.
 */
function dynamicCode(x: string): string | null {
  let v = x;
  for (let guard = 0; guard < 50; guard++) {
    SANITIZER_ANY_RE.lastIndex = 0;
    const m = SANITIZER_ANY_RE.exec(v);
    if (!m) break;
    const open = m.index + m[0].length - 1;
    const close = closeParen(v, open);
    if (close < 0) return null;
    v = v.slice(0, m.index) + ' 0 ' + v.slice(close);
  }
  let out = '';
  for (let i = 0; i < v.length; i++) {
    const ch = v[i]!;
    if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < v.length && v[j] !== ch) j += v[j] === '\\' ? 2 : 1;
      if (j >= v.length) return null;
      i = j;
      out += ' 0 ';
    } else if (ch === '`') {
      let j = i + 1;
      while (j < v.length && v[j] !== '`') {
        if (v[j] === '\\') { j += 2; continue; }
        if (v[j] === '$' && v[j + 1] === '{') {
          let depth = 1;
          let k = j + 2;
          while (k < v.length && depth > 0) {
            if (v[k] === '{') depth++;
            else if (v[k] === '}') depth--;
            else if (v[k] === '`') return null; // nested template: give up
            if (depth > 0) k++;
          }
          if (depth !== 0) return null;
          out += ` (${v.slice(j + 2, k)}) `;
          j = k + 1;
          continue;
        }
        j++;
      }
      if (j >= v.length) return null;
      i = j;
    } else out += ch;
  }
  return out.replace(HARMLESS_CODE_RE, ' 0 ');
}

function xssWarning(): RuleRefinement {
  return {
    severity: 'warning',
    title: 'HTML sink fed by a dynamic value (review)',
    recommendation:
      'A dynamic value reaches a raw HTML sink; review: confirm the HTML is trusted or sanitized. Prefer textContent or framework-escaped rendering, or sanitize with DOMPurify.sanitize() before inserting it.',
  };
}

/** The assigned name says what the random value is for: a real credential, or throwaway plumbing. */
const RANDOM_CREDENTIAL_WORDS = new Set(['session', 'reset', 'otp', 'password', 'passwd', 'apikey', 'auth', 'csrf', 'verification', 'verify', 'invite', 'magic', 'login', 'access', 'refresh', 'salt', 'nonce', 'api']);
const RANDOM_PLUMBING_WORDS = new Set(['cache', 'jitter', 'backoff', 'retry', 'trace', 'correlation', 'toast', 'row', 'element', 'ui', 'dom', 'temp', 'tmp', 'scrap', 'scraper', 'crawl', 'dev', 'ephemeral', 'fallback', 'mock', 'fake', 'test']);
const nameWords = (n: string): string[] => n.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
const hasWord = (n: string, set: Set<string>): boolean => nameWords(n).some((w) => set.has(w));
const RANDOM_DEV_COMMENT_RE = /dev(?:elopment)?[-\s]+(?:only|fallback|mode)|ephemeral|only in dev|not for production|non-?production|regenerated on each|throwaway/i;
const PY_SERVER_FRAMEWORK_RE = /\b(?:flask|django|fastapi|starlette|aiohttp\.web|tornado|bottle|sanic)\b/i;
const PY_CLIENT_SCRAPER_RE = /\b(?:requests|httpx|bs4|BeautifulSoup|scrapy|selenium|playwright|aiohttp)\b|scrap|crawl/i;

/** Python block headers (walking up by indentation) that make an assignment development-only. */
const DEV_BRANCH_RE = /\b(?:if|elif)\b[^\n]*(?:\bDEBUG\b|\bdebug\b|\bdev(?:elopment)?\b|\blocal\b|\btesting\b|not\s+(?:prod|production))/;
function refineDevOnlySecretKey({ source, lineNo, relPath }: RuleContext): RuleRefinement | undefined {
  const note = { severity: 'warning' as const, title: 'Hardcoded SECRET_KEY used only in a development / DEBUG branch (make sure production sets its own)' };
  // A test module (`tests.py`, `test-imports.py`) configures settings for the test run, never for a deployment.
  if (isTestishFileName(relPath)) return { severity: 'info', title: 'Hardcoded SECRET_KEY in a test module (not deployed)' };
  if (/(?:^|\/)(?:settings\/)?(?:dev|local|development|debug)[\w.]*\.py$/i.test(relPath)) return note;
  const lines = source.split('\n');
  const indent = (l: string): number => l.length - l.trimStart().length;
  let want = indent(lines[lineNo - 1] ?? '');
  for (let i = lineNo - 2; i >= 0 && want > 0 && lineNo - i < 40; i--) {
    const l = lines[i]!;
    if (!l.trim() || l.trim().startsWith('#')) continue;
    if (indent(l) < want) {
      want = indent(l);
      if (DEV_BRANCH_RE.test(l)) return note;
    }
  }
  return undefined;
}

function refineInsecureRandom(c: RuleContext): RuleRefinement | undefined {
  const name = (/([\w$]*)$/.exec(c.line.slice(0, c.index))?.[1] ?? '') + (/^([\w$]*)/.exec(c.match)?.[1] ?? '');
  const lines = c.source.split('\n');
  const above = lines.slice(Math.max(0, c.lineNo - 4), c.lineNo - 1).join('\n');
  const info = (why: string): RuleRefinement => ({ severity: 'info', title: `Math.random() / random for ${why} (not a secret; use crypto if it ever protects something)` });
  // A dev-only fallback: the comment or the name says so, and a real credential name is not in play.
  if (RANDOM_DEV_COMMENT_RE.test(above) || hasWord(name, new Set(['dev', 'ephemeral', 'fallback']))) return info('a development-only fallback');
  if (hasWord(name, RANDOM_PLUMBING_WORDS) && !hasWord(name, RANDOM_CREDENTIAL_WORDS)) return info('a cache key, id or throwaway value');
  if (/\.py$/i.test(c.relPath) && PY_CLIENT_SCRAPER_RE.test(c.source) && !PY_SERVER_FRAMEWORK_RE.test(c.source) && !hasWord(name, RANDOM_CREDENTIAL_WORDS)) {
    return info('a protocol / session id in a client or scraper script');
  }
  return undefined;
}

const BUNDLE_DIR_RE = /(?:^|\/)(?:public|dist|build|out|vendor|vendors|third[-_]?party|\.next|\.nuxt)\//i;
const BUNDLE_PATH_RE = /(?:^|\/)(?:assets|static)\/|\.min\.[cm]?js$|[-.]bundle\.[cm]?js$|\.chunk\.[cm]?js$/i;
/** Built, minified or vendored JavaScript: in a build-output folder / `.min.js`, or with a line so long no human wrote it. */
function isBundledAssetFile(relPath: string, source: string, strict = false): boolean {
  if (/\.min\.[cm]?js$/i.test(relPath)) return true;
  let longest = 0;
  let from = 0;
  while (from < source.length && longest <= 2000) {
    const nl = source.indexOf('\n', from);
    const end = nl === -1 ? source.length : nl;
    longest = Math.max(longest, end - from);
    from = end + 1;
  }
  if (longest > 2000) return true;
  return (!strict && BUNDLE_DIR_RE.test(relPath)) || (BUNDLE_PATH_RE.test(relPath) && longest > 400);
}

/** JavaScript / TypeScript rules. */
const JS_RULES: LineRule[] = [
  {
    rule: 'eval-usage',
    title: 'Use of eval() / new Function() (code injection risk)',
    severity: 'critical',
    category: 'security',
    // The eval() builtin and `new Function(`; `db.eval(x)`, `regex.exec(s)` and `my_eval(x)` are not code injection.
    re: /(?:(?<![.\w$])|(?<=\b(?:window|globalThis|global|self)\.))eval\s*\(|\bnew\s+Function\s*\(/,
    exts: JS,
    evidence: true,
    // `new Function('exports', code)` over a constant string (or eval of a literal) runs only code the developer wrote;
    // in a build / check script the argument is the developer's own file.
    refine: (c) => {
      const open = c.offset + c.match.length - 1;
      if (c.source[open] === '(' && callArgsAreConstant(c.source, open)) return { skip: true };
      // A minified / vendored / built bundle (public/, dist/, vendor/, *.min.js, or a very long line) is third-party code, not the app's own eval.
      if (isBundledAssetFile(c.relPath, c.source)) {
        return { severity: 'info', title: 'eval() / new Function() inside a minified or vendored bundle (third-party library code, not your own call)' };
      }
      if (isScriptPath(c.relPath) || ROOT_SCRIPT_RE.test(c.relPath)) {
        return { severity: 'info', title: 'eval() / new Function() in a build or check script (runs your own code, not a visitor\'s input)' };
      }
      if (c.source[open] === '(') {
        const close = closeParen(c.source, open);
        const args = close > open ? c.source.slice(open, close) : c.line;
        if (hasDirectRequestInput(args)) return provenInjection('eval() / new Function() on request input (remote code execution)');
      }
      return undefined;
    },
    owasp: 'A05:2025',
    cwe: 'CWE-95',
    recommendation:
      'Remove eval()/new Function(). Parse JSON with JSON.parse and replace dynamic code execution with explicit logic.',
  },
  {
    rule: 'command-injection',
    title: 'Shell command built from variables (command injection)',
    severity: 'critical',
    category: 'security',
    re: /\b(?:exec|execSync|spawnSync)\s*\(\s*[`'"][^`'"]*\$\{/,
    exts: JS,
    // A build / release / CI helper runs with the maintainer's own argv, env and constants. Only request-derived data makes it a hole.
    // A database handle's exec() runs SQL, and a command made only of constants / server env values has nothing to inject.
    refine: (c) =>
      isNonShellExec(c.line, c.source) || (!REQUEST_DATA_RE.test(c.line) && allInterpolationsLiteralBacked(c.source, c.line))
        ? { skip: true }
        : allHolesShellQuoted(c.source, c.line)
        ? { severity: 'info', title: 'Shell command whose interpolated values are shell-quoted (cannot extend the command; keep every value quoted)' }
        : !REQUEST_DATA_RE.test(c.line) && allHolesEnvOrConstant(c.source, c.line)
        ? { severity: 'info', title: 'Shell command built from the server\'s own environment (set by whoever deploys it, not by a visitor)' }
        : (isScriptPath(c.relPath) || ROOT_SCRIPT_RE.test(c.relPath)) && !REQUEST_DATA_RE.test(c.line)
        ? { severity: 'info', title: 'Shell command built from variables in a build / release script (values come from the maintainer, not a visitor)' }
        : undefined,
    owasp: 'A05:2025',
    cwe: 'CWE-78',
    recommendation:
      'Never interpolate input into a shell string. Use execFile/spawn with an argument array, and validate inputs against an allowlist.',
    evidence: true,
  },
  {
    rule: 'xss-sink',
    title: 'Unsafe HTML sink (cross-site scripting)',
    severity: 'critical',
    category: 'security',
    re: /\b(?:innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write)\b/,
    exts: JS,
    // Severity depends on what reaches the sink: constants and sanitized values are fine, request-like input is critical.
    refine: xssRefinement,
    owasp: 'A05:2025',
    cwe: 'CWE-79',
    recommendation:
      'Avoid raw HTML sinks. Use textContent, framework-escaped rendering, or sanitize with DOMPurify before inserting user data.',
  },
  {
    rule: 'cors-wildcard',
    title: 'CORS configured to allow any origin (*)',
    severity: 'warning',
    category: 'security',
    re: /Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*|cors\s*\(\s*\{[^}]*origin\s*:\s*['"]\*/,
    exts: JS,
    context: 'any', // the header name is itself a string
    // Supabase Edge Functions authenticate with the Authorization bearer token, which another site does not have;
    // `*` is the documented setting there (browsers never send cookies to a `*` origin).
    // Elsewhere `*` is only a problem when the response can carry the caller's credentials: the credentials header /
    // `credentials: true`, or a cookie / session authenticated API. A bearer-token or public API with `*` exposes
    // nothing a stranger's page could use, and mock / dev servers are not deployed.
    refine: ({ relPath, source, lineNo }) => {
      if (/(?:^|\/)supabase\/functions\//.test(relPath)) {
        return { severity: 'info', title: 'CORS allows any origin (*) on a Supabase Edge Function (fine with bearer-token auth)' };
      }
      if (CORS_DEV_PATH_RE.test(relPath)) return { severity: 'info', title: 'CORS allows any origin (*) in a mock / dev server' };
      // Credentials next to this `*` (a few lines either side), or a cookie / session read anywhere: the response can carry the caller's identity.
      const lines = source.split('\n');
      const near = lines.slice(Math.max(0, lineNo - 5), lineNo + 4).join('\n');
      if (CORS_CREDENTIALS_RE.test(near) && !CORS_NO_CREDENTIALS_RE.test(near)) return undefined;
      if (CORS_COOKIE_AUTH_RE.test(source)) return undefined;
      return { severity: 'info', title: 'CORS allows any origin (*) on an API without credentials or cookie sessions (fine for public or bearer-token APIs)' };
    },
    owasp: 'A02:2025',
    cwe: 'CWE-942',
    recommendation:
      'Restrict CORS to an explicit allowlist of trusted origins instead of "*", especially for credentialed requests.',
  },
  {
    rule: 'tls-verification-disabled',
    title: 'TLS certificate verification disabled',
    severity: 'critical',
    category: 'security',
    re: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0/,
    exts: JS,
    context: 'any', // process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0' starts inside a string
    skip: ({ source, offset, line, index }) => isCommentedAt(line, index) || underDevGuard(source, offset),
    // Inside a multi-line template literal the text is code that a generator writes into another project, not code that runs here.
    refine: (c) =>
      c.span && c.span.kind === 'template' && c.span.lastLine > c.span.firstLine
        ? { severity: 'info', title: 'TLS verification switched off in generated code (a template literal; check the project it generates)' }
        : undefined,
    owasp: 'A04:2025',
    cwe: 'CWE-295',
    recommendation:
      'Never disable certificate validation. Fix the underlying trust chain instead of setting rejectUnauthorized:false.',
  },
  {
    rule: 'weak-hash',
    title: 'Weak hash algorithm (MD5/SHA1)',
    severity: 'warning',
    category: 'security',
    re: /createHash\s*\(\s*['"](?:md5|sha1)['"]/i,
    exts: JS,
    refine: refineWeakHash,
    owasp: 'A04:2025',
    cwe: 'CWE-327',
    recommendation:
      'Use SHA-256+ for integrity and a slow KDF (bcrypt/scrypt/argon2) for passwords — never MD5/SHA1.',
  },
  {
    rule: 'insecure-random',
    title: 'Math.random() used for security-sensitive value',
    severity: 'warning',
    category: 'security',
    re: /(?:token|secret|otp|nonce|salt|password)\s*=\s*[^;\n]{0,60}Math\.random\s*\(/i,
    exts: JS,
    // Dev-only fallbacks, cache keys, jitter and UI ids are not secrets; a session / reset / api key / otp / password value is.
    refine: refineInsecureRandom,
    owasp: 'A04:2025',
    cwe: 'CWE-338',
    recommendation:
      'Use crypto.randomBytes / crypto.randomUUID for tokens, salts, and nonces — Math.random() is predictable.',
  },
  {
    rule: 'log-injection',
    title: 'User input logged without sanitization (log injection)',
    severity: 'info',
    category: 'security',
    re: /console\.(?:log|error|info)\s*\([^)]*\breq\.(?:body|query|params|headers)/,
    exts: JS,
    owasp: 'A09:2025',
    cwe: 'CWE-117',
    recommendation:
      'Sanitize/encode user-controlled values before logging, or log structured fields so injected newlines cannot forge log entries.',
  },
  {
    rule: 'jwt-none-alg',
    title: 'JWT configured with the "none" algorithm (signature bypass)',
    severity: 'critical',
    category: 'security',
    re: /algorithms?\s*:\s*\[?\s*['"]none['"]/i,
    exts: JS,
    owasp: 'A02:2025',
    cwe: 'CWE-347',
    recommendation:
      'Never accept the "none" JWT algorithm — it disables signature verification. Pin a strong algorithm (RS256/HS256) and verify signatures.',
  },
  {
    rule: 'jwt-hardcoded-secret',
    title: 'JWT signed/verified with a hardcoded secret (anyone can forge login tokens)',
    severity: 'critical',
    category: 'security',
    // jwt.sign(payload, 'literal') / jsonwebtoken.verify(t, "literal") / jose with TextEncoder|Buffer of a literal.
    re: new RegExp(
      [
        `\\b(?:jwt|jsonwebtoken)\\.(?:sign|verify)\\s*\\((?:[^\\n\\[\\]]|\\[[^\\]'"\`\\n]*\\]){0,300}?,\\s*(["'\`])(?![^"'\`\\n]*\\$\\{)[^"'\`\\n]{3,}\\1\\s*[,)]`,
        `\\.sign\\s*\\(\\s*(?:new\\s+TextEncoder\\s*\\(\\s*\\)\\s*\\.encode|Buffer\\.from)\\s*\\(\\s*(["'\`])(?![^"'\`\\n]*\\$\\{)[^"'\`\\n]{3,}\\2`,
        `\\bjwtVerify\\s*\\([^\\n\\[\\]]{0,200}?,\\s*(?:new\\s+TextEncoder\\s*\\(\\s*\\)\\s*\\.encode|Buffer\\.from)\\s*\\(\\s*(["'\`])(?![^"'\`\\n]*\\$\\{)[^"'\`\\n]{3,}\\3`,
      ].join('|'),
    ),
    exts: JS,
    beforeSecrets: true,
    owasp: 'A02:2025',
    cwe: 'CWE-798',
    recommendation:
      'Anyone who reads this code (or the bundle, repo or a leaked copy) can mint valid login tokens for any user. Load the signing secret from an environment variable or secret manager, use a long random value, and rotate it now — all tokens signed with the old one must be treated as forgeable.',
  },
  {
    rule: 'insecure-cookie',
    title: 'Cookie set with httpOnly disabled',
    severity: 'warning',
    category: 'security',
    re: /httpOnly\s*:\s*false/i,
    exts: JS,
    owasp: 'A05:2025',
    cwe: 'CWE-1004',
    recommendation:
      'Set httpOnly:true on session/auth cookies so client-side JS cannot read them, plus secure:true and an appropriate sameSite.',
  },
];

/** `{TABLES[kind]}`, `{OPEN_STATUSES}`: module constants (or a lookup in one) can only produce the values you wrote. */
const PY_CONST_EXPR_RE = /^[A-Z][A-Z0-9_]*(?:\[[^\[\]]+\])*(?:\.\w+)?$/;
/** `{table}`, `{where_clause}`, `{' AND '.join(conditions)}`: SQL identifiers / clauses the code composes itself. */
const PY_CLAUSE_EXPR_RE =
  /^(?:(?:['"][^'"]*['"])\.join\(\s*[\w.]+\s*\)|\w*(?:where|clause|condition|filter|placeholder|column|cols|field|set_sql|sets|updates|order_by|orderby|sort|table|tbl|schema)\w*)$/i;

/** `{qn(column)}`, `{schema_editor.quote_name(table)}`, `{connection.ops.quote_name(t)}`: the identifier is quoted by the database layer, so it cannot break out. */
const PY_QUOTED_IDENT_EXPR_RE = /^(?:[\w.]+\.)?(?:qn|quote_name|quote_ident|quote_identifier|quote_table|quote_column|quote_table_name|quote_column_name)\(\s*(?:[\w.]+(?:\[[^\[\]]+\])?|'[^']*'|"[^"]*")\s*\)$/;

/** The `{...}` expressions of the f-string a py-sql-fstring match starts in (single-line f-strings only). */
function pyFstringExprs(line: string, index: number): string[] | null {
  const m = /^(?:rb|br|fr|rf|f)(['"])/i.exec(line.slice(index));
  if (!m) return null;
  const q = m[1]!;
  if (line.slice(index + m[0].length, index + m[0].length + 2) === q + q) return null; // triple-quoted: may span lines
  const out: string[] = [];
  let i = index + m[0].length;
  while (i < line.length && line[i] !== q) {
    if (line[i] === '\\') { i += 2; continue; }
    if (line[i] === '{' && line[i + 1] === '{') { i += 2; continue; }
    if (line[i] === '{') {
      let depth = 1;
      let j = i + 1;
      while (j < line.length && depth > 0) {
        if (line[j] === '{') depth++;
        else if (line[j] === '}') depth--;
        if (depth > 0) j++;
      }
      if (depth !== 0) return null;
      out.push(line.slice(i + 1, j).replace(/![rsa]$|:[^'"\]\)]*$/, '').trim());
      i = j + 1;
      continue;
    }
    i++;
  }
  return i < line.length ? out : null;
}

/**
 * f-string SQL whose holes are only module constants is not injectable: drop it. Holes that are identifiers or
 * clauses the code composes (table names, a WHERE built from literal fragments with ? placeholders) cannot be
 * parameterized anyway: a warning to check they come from a fixed list. Anything else stays critical.
 */
/** `{', '.join('?' * len(xs))}`, `{','.join(['%s'] * n)}`, `{', '.join('?' for _ in ids)}`: generated placeholders. */
const PY_PLACEHOLDERS_EXPR_RE =
  /^(['"])[^'"]*\1\.join\(\s*(?:\[?\s*(['"])(?:\?|%s)\2\s*\]?\s*\*\s*[\w.()\s]+|(['"])(?:\?|%s)\3\s+for\s+\w+\s+in\s+[\w.()\s]+)\s*\)$/;
/** `{', '.join(f'{f} = ?' for f in fields)}`: a SET / WHERE list of `column = ?` built from field names. */
const PY_ASSIGN_LIST_EXPR_RE = /^(['"])[^'"]*\1\.join\(\s*f(['"])\{\w+\}\s*=\s*(?:\?|%s|:\w+)\2\s+for\s+\w+\s+in\s+[\w.()\s]+\)$/;

/** Split call arguments at top-level commas (a trailing `)` and anything after it is ignored). */
function splitPyArgs(text: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === '"' || ch === "'") {
      const q = ch;
      let j = i + 1;
      while (j < text.length && text[j] !== q) j += text[j] === '\\' ? 2 : 1;
      cur += text.slice(i, j + 1);
      i = j;
      continue;
    }
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) {
      if (depth === 0) break;
      depth--;
    }
    if (ch === ',' && depth === 0) {
      out.push(cur);
      cur = '';
    } else cur += ch;
  }
  if (cur.trim()) out.push(cur);
  return out;
}

/** If `name` is a parameter of the `def` that contains line `useLine`: the function name, the parameter index and whether it is a method (`self`). */
function pyParamPosition(source: string, name: string, useLine: number): { fn: string; index: number; method: boolean } | null {
  const lines = source.split('\n');
  for (let i = Math.min(useLine, lines.length) - 1; i >= 0; i--) {
    const m = /^([ \t]*)(?:async\s+)?def\s+(\w+)\s*\(([^)]*)/.exec(lines[i]!);
    if (!m) continue;
    // the signature may span lines: read until the closing paren
    let sig = m[3]!;
    for (let k = i + 1; k < lines.length && !/\)\s*(?:->[^:]*)?:/.test(lines[k - 1]!) && k < i + 12; k++) sig += ' ' + lines[k]!;
    const params = splitPyArgs(sig.split(')')[0]!).map((p) => p.trim().replace(/[:=].*$/, '').replace(/^\*+/, ''));
    const idx = params.indexOf(name);
    return idx < 0 ? null : { fn: m[2]!, index: idx, method: params[0] === 'self' || params[0] === 'cls' };
  }
  return null;
}

/**
 * Is the identifier `name` fixed by the code itself: assigned from a literal, an UPPERCASE constant (or a lookup in one),
 * a `for` loop over a literal list / constant, or another fixed name? Python source text only, bounded depth.
 */
function pyFixedName(source: string, name: string, depth = 0, seen = new Set<string>(), useLine = 0): boolean {
  if (!/^[A-Za-z_]\w*$/.test(name)) return false;
  if (seen.has(name)) return true; // a cycle of definitions adds no outside source
  if (depth > 6) return false;
  seen.add(name);
  const esc = name.replace(/[$]/g, '\\$');
  const fixedRhs = (rhs: string): boolean => {
    const r = rhs.trim();
    // `a, b = [], []`: every element fixed.
    if (/^(?:\[\s*\]|\(\s*\)|\{\s*\})(?:\s*,\s*(?:\[\s*\]|\(\s*\)|\{\s*\}))+$/.test(r)) return true;
    if (/^(?:[rbfu]*(['"]).*\1|\[[^\]]*\]|\([^)]*\)|\{[^}]*\})$/i.test(r) && !/\{[^}]*\}["']/.test(r)) return !/^f['"]/i.test(r);
    if (/^[A-Z][A-Z0-9_]*(?:\.\w+\([^)]*\)|\[[^\]]*\]|\.\w+)*$/.test(r)) return true;
    const call = /^(?:list|tuple|set|sorted)\(\s*([\w.]+?)(?:\.(?:keys|values|items)\(\))?\s*\)$/.exec(r);
    if (call) return call[1]!.split('.').every((p) => pyFixedName(source, p, depth + 1, seen) || /^[A-Z][A-Z0-9_]*$/.test(p));
    const sub = /^([A-Za-z_]\w*)(?:\.get\([^)]*\)|\[[^\]]*\])$/.exec(r);
    if (sub) return pyFixedName(source, sub[1]!, depth + 1, seen) || /^[A-Z][A-Z0-9_]*$/.test(sub[1]!);
    return /^[A-Za-z_]\w*$/.test(r) && pyFixedName(source, r, depth + 1, seen);
  };
  // A parameter of the enclosing function: fixed only when every call in this file passes a fixed value at that position.
  if (useLine > 0) {
    const param = pyParamPosition(source, name, useLine);
    if (param) {
      const calls = [...source.matchAll(new RegExp(`(?<!def\\s)\\b${param.fn}\\s*\\(([^\\n]*)`, 'g'))];
      if (calls.length === 0) return false;
      for (const m of calls) {
        const args = splitPyArgs(m[1]!);
        const a = args[param.index - (param.method ? 1 : 0)]?.trim();
        if (!a || !(/^(['"]).*\1$/.test(a) || pyFixedName(source, a.replace(/^\w+=/, ''), depth + 1, seen, source.slice(0, m.index).split('\n').length))) return false;
      }
      return true;
    }
  }
  let sawDef = false;
  const assign = new RegExp(`^[ \\t]*(?:[\\w, ]*,\\s*)?${esc}\\s*(?:,[\\w, ]*)?(?::\\s*[\\w\\[\\], .]+)?=(?!=)\\s*([^\\n]+)$`, 'gm');
  for (const m of source.matchAll(assign)) {
    sawDef = true;
    if (!fixedRhs(m[1]!)) return false;
  }
  const loop = new RegExp(`^[ \\t]*for\\s+(?:[\\w, ]*,\\s*)?${esc}\\s*(?:,[\\w, ]*)?\\s+in\\s+([^:\\n]+):`, 'gm');
  for (const m of source.matchAll(loop)) {
    sawDef = true;
    const it = m[1]!.trim();
    if (!(/^[\[(].*[\])]$/.test(it) || /^[A-Z][A-Z0-9_]*(?:\.\w+\(\))?$/.test(it) || fixedRhs(it.replace(/\.(?:keys|values|items)\(\)$/, '')))) return false;
  }
  // `for key, col in [("a", "x"), ("b", "y")]:` spread over several lines: only string literals inside.
  for (const m of source.matchAll(new RegExp(`^[ \\t]*for\\s+(?:[\\w, ]*,\\s*)?${esc}\\s*(?:,[\\w, ]*)?\\s+in\\s+(\\[[^\\]:]*\\])\\s*:`, 'gm'))) {
    if (!m[1]!.includes('\n')) continue; // one-line loops are checked above
    sawDef = true;
    if (/[^\s,()[\]]/.test(m[1]!.replace(/(['"])(?:\\.|(?!\1).)*\1/g, ''))) return false;
  }
  if (!sawDef) return false;
  // A list that grows by `.append(...)` takes only string literals, or f-strings over fixed names (`fields.append(f"{col} = ?")`);
  // checked inside the function that uses it, so another function's list of the same name does not count.
  const scope = useLine > 0 ? pyEnclosingDef(source, useLine) : source;
  for (const m of scope.matchAll(new RegExp(`\\b${esc}\\.(?:append|insert)\\s*\\(\\s*(?:\\d+\\s*,\\s*)?([^\\n]*)`, 'g'))) {
    if (/^(['"])(?:\\.|(?!\1).)*\1\s*\)/.test(m[1]!)) continue;
    const f = /^f(['"])((?:\\.|(?!\1).)*)\1\s*\)/.exec(m[1]!);
    if (f) {
      const braces = [...f[2]!.matchAll(/\{([^{}]*)\}/g)].map((b) => b[1]!.trim());
      if (braces.every((b) => pyFixedName(source, b, depth + 1, seen, useLine))) continue;
      return false;
    }
    const arg = splitPyArgs(m[1]!.replace(/\)\s*(?:;.*)?$/, ''))[0]?.trim() ?? '';
    if (!pyFixedName(source, arg, depth + 1, seen)) return false;
  }
  // `name = {}` then `name[key] = ...`: the keys (the columns) must be fixed too; `.update(...)` / `|=` take anything.
  if (new RegExp(`\\b${esc}\\.update\\(|\\b${esc}\\s*\\|=`).test(source)) return false;
  for (const m of source.matchAll(new RegExp(`\\b${esc}\\[([^\\]\\n]+)\\]\\s*=(?!=)`, 'g'))) {
    const key = m[1]!.trim();
    if (!/^(['"]).*\1$/.test(key) && !pyFixedName(source, key, depth + 1, seen)) return false;
  }
  return true;
}

/**
 * `pickle.load(f)` of a file the program itself opens from a fixed path (a cache / feature file it wrote) is not the
 * untrusted-bytes case; bytes handed to `pickle.loads(data)` and apps that take requests or downloads in the same file are.
 */
const PICKLE_UNTRUSTED_RE = /\b(?:request|flask|fastapi|UploadFile|recv|socket|urlopen|requests|httpx|aiohttp|boto3|redis|base64|b64decode)\b/;
function refinePickle({ source, line, lineNo, match }: RuleContext): RuleRefinement | undefined {
  if (/pickle\.loads\s*\(/.test(match)) return undefined;
  if (PICKLE_UNTRUSTED_RE.test(source)) return undefined;
  const lines = source.split('\n');
  const near = lines.slice(Math.max(0, lineNo - 4), lineNo).join('\n');
  if (/\bpickle\.load\s*\(\s*\w+\s*\)/.test(line) && /\bopen\s*\(|\.open\s*\(/.test(near)) {
    return { severity: 'info', title: 'pickle.load of a local file (safe only if nobody else can write that file)' };
  }
  return undefined;
}

/**
 * Python `"UPDATE t SET " + ", ".join(fields) + " WHERE id = ?"`: every operand of the concatenation is a string literal, a
 * `sep.join(name)` or a bare name, and each name is fixed by the code (built only from literals): no value reaches the SQL text.
 */
function pyConcatAllFixed(c: RuleContext): boolean {
  const q = c.line.slice(c.index).search(/["']/);
  if (q < 0) return false;
  const text = c.line.slice(c.index + q);
  if (!/["']\s*\+/.test(text)) return false;
  const operands: string[] = [];
  let depth = 0;
  let cur = '';
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === '"' || ch === "'") {
      let j = i + 1;
      while (j < text.length && text[j] !== ch) j += text[j] === '\\' ? 2 : 1;
      cur += text.slice(i, j + 1);
      i = j;
      continue;
    }
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) {
      if (depth === 0) break;
      depth--;
    } else if (depth === 0 && (ch === ',' || ch === ';')) break;
    if (depth === 0 && ch === '+') {
      operands.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  operands.push(cur.trim());
  return operands.every((o) => {
    if (/^(['"])(?:\\.|(?!\1).)*\1$/.test(o)) return true;
    const join = /^(['"])(?:\\.|(?!\1).)*\1\.join\(\s*([A-Za-z_]\w*)\s*\)$/.exec(o);
    if (join) return pyFixedName(c.source, join[2]!, 0, new Set<string>(), c.lineNo);
    return /^[A-Za-z_]\w*$/.test(o) && pyFixedName(c.source, o, 0, new Set<string>(), c.lineNo);
  });
}

/** Source of the `def` block that holds 1-based line `lineNo` (the whole file when there is none). */
function pyEnclosingDef(source: string, lineNo: number): string {
  const lines = source.split('\n');
  let start = -1;
  let indent = 0;
  for (let i = Math.min(lineNo - 1, lines.length - 1); i >= 0; i--) {
    const m = /^(\s*)(?:async\s+)?def\s/.exec(lines[i]!);
    if (m) {
      start = i;
      indent = m[1]!.length;
      break;
    }
  }
  if (start < 0) return source;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    const m = /^(\s*)(?:async\s+)?def\s|^(\s*)@\w/.exec(lines[i]!);
    if (m && (m[1] ?? m[2] ?? '').length <= indent) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join('\n');
}

// The name must not say the opposite: `invalid_columns`, `disallowed`, `BLOCKED_HOSTS` list what to refuse, not what to accept.
const PY_ALLOWLIST = String.raw`(?:self\.|cls\.)?(?!\w*(?:[Ii]nvalid|INVALID|[Dd]isallow|DISALLOW|[Uu]nallow|UNALLOW|[Nn]ot_?[Aa]llow|NOT_?ALLOW|[Bb]lock|BLOCK|[Dd]eny|DENY|[Ff]orbid|FORBID|[Bb]anned|BANNED|[Rr]eserved|RESERVED))(?:\w*(?:allow|whitelist|valid|permitted)\w*|[A-Z][A-Z0-9_]+)`;
const PY_REQUEST_SOURCE_RE = /\b(?:request|req|input|argv|params|query_params|path_params|form|body|payload|event|websocket)\b/;

/** The statement starting on `lines[i]`, followed to the line that closes its brackets. */
function pyStatement(lines: string[], i: number): string {
  let out = '';
  let depth = 0;
  for (let k = i; k < Math.min(lines.length, i + 20); k++) {
    out += `${lines[k]}\n`;
    for (const ch of lines[k]!) depth += '([{'.includes(ch) ? 1 : ')]}'.includes(ch) ? -1 : 0;
    if (depth <= 0) break;
  }
  return out;
}

/** True when anything written into `name` (`x`, or `self.x`) can come from the request, directly or through another name. */
function pyFromRequest(lines: string[], name: string, seen: Set<string>): boolean {
  if (seen.has(name)) return false;
  seen.add(name);
  const id = name.replace(/\./g, '\\.');
  const write = new RegExp(`(?<![\\w.])${id}(?![\\w.])\\s*(?::[^=]+)?[-+|&]?=(?!=)|(?<![\\w.])${id}\\.(?:append|extend|add|update|insert)\\s*\\(|\\bfor\\s+${id}\\s+in\\b`);
  for (let i = 0; i < lines.length; i++) {
    const at = write.exec(lines[i]!);
    if (!at) continue;
    const value = pyStatement(lines, i).slice(at.index + at[0].length);
    if (PY_REQUEST_SOURCE_RE.test(value)) return true;
    for (const other of value.replace(/(['"])(?:\\.|(?!\1).)*\1/g, ' ').match(/(?<![\w.])(?:self\.)?[A-Za-z_]\w*/g) ?? []) {
      if (pyFromRequest(lines, other, seen)) return true;
    }
  }
  return false;
}

/**
 * `if name not in ALLOWED: return` in the same or an outer block of the query, or `for name in self.allowed_tables:` around
 * it, with the name not bound again in between and a list that does not come from the request. Anything else keeps the warning.
 */
function pyAllowlisted(source: string, name: string, lineNo: number): boolean {
  if (!/^[A-Za-z_]\w*$/.test(name)) return false;
  const all = source.split('\n').map((l) => l.replace(/\r$/, ''));
  const lines = all.slice(0, lineNo);
  const indent = (l: string): number => /^[ \t]*/.exec(l)![0].length;
  const isCode = (l: string): boolean => l.trim() !== '' && !l.trim().startsWith('#');
  let def = lines.length - 1;
  while (def >= 0 && !/^\s*(?:async\s+)?def\s/.test(lines[def]!)) def--;
  const signature = def >= 0 ? pyStatement(lines, def) : '';
  const guard = new RegExp(`^\\s*if\\s+${name}(?:\\.(?:lower|upper|strip)\\(\\))*\\s+not\\s+in\\s+(${PY_ALLOWLIST})\\s*:\\s*(?:(?:return|raise)\\b|(?:#.*)?$)`);
  const loop = new RegExp(`^\\s*for\\s+${name}\\s+in\\s+(${PY_ALLOWLIST})\\s*:`);
  const rebound = new RegExp(
    `(?:^|;)\\s*(?:[\\w*()\\[\\]]+\\s*,\\s*)*[(\\[*]*\\s*${name}\\b\\s*(?:[,)\\]][\\w\\s,*()\\[\\]]*)?(?::[^=]*)?(?:\\*\\*|//|<<|>>|[-+*/%|&^@])?=(?!=)|\\b${name}\\s*:=|\\bfor\\s[^:]*\\b${name}\\b[^:]*\\sin\\b|\\b(?:as|import)\\s+${name}\\b`,
  );
  for (let at = def + 1; at < lines.length; at++) {
    let m = guard.exec(lines[at]!);
    const isGuard = m !== null;
    // `if ...:` alone on its line: the block must start by leaving.
    if (m && !/:\s*(?:return|raise)\b/.test(lines[at]!) && !/^\s*(?:return|raise)\b/.test(all.slice(at + 1).find(isCode) ?? '')) continue;
    m = m ?? loop.exec(lines[at]!);
    if (!m) continue;
    const list = m[1]!;
    const between = lines.slice(at + 1);
    const depth = indent(lines[at]!);
    // A guard holds for its own block and those inside it; a loop only for its body.
    if (between.some((l) => isCode(l) && (isGuard ? indent(l) < depth : indent(l) <= depth))) continue;
    if (between.some((l) => rebound.test(l))) continue;
    // A list handed to this function as an argument is whatever the caller passed.
    if (!list.includes('.') && new RegExp(`[(,]\\s*\\*{0,2}${list}\\b`).test(signature)) continue;
    if (!pyFromRequest(all, list.replace(/^cls\./, 'self.'), new Set())) return true;
  }
  return false;
}

function refinePySqlFstring(c: RuleContext): RuleRefinement | undefined {
  const exprs = pyFstringExprs(c.line, c.index);
  if (!exprs || exprs.length === 0) return undefined;
  // Text handed to a SQL parser (sqlglot.parse_one / transpile) is parsed, never executed, and a value that went through an identifier-quoting helper is not a string a caller can break out of.
  const callWindow = c.source.split('\n').slice(Math.max(0, c.lineNo - 3), c.lineNo).join('\n');
  if (/\bsqlglot\.(?:parse_one|parse|transpile)\s*\(\s*$|\bparse_one\s*\(\s*$|\bsqlglot\.(?:parse_one|parse|transpile)\s*\(\s*f["']/m.test(callWindow)) return { skip: true };
  const bare = exprs.map((e) => e.trim());
  if (bare.every((e) => pyAllowlisted(c.source, e, c.lineNo))) {
    return { severity: 'info', title: 'SQL f-string with a name checked against an allowlist in the code' };
  }
  if (bare.every((e) => /^[A-Za-z_]\w*$/.test(e) && new RegExp(`^\\s*${e}\\s*=\\s*(?:\\w+\\.)*(?:quote|escape|format_ident|sanitize)\\w*\\(`, 'm').test(c.source) && !new RegExp(`^\\s*${e}\\s*=\\s*(?!(?:\\w+\\.)*(?:quote|escape|format_ident|sanitize))`, 'm').test(c.source))) return { skip: true };
  // `{table}` / `{', '.join(cols)}` where every name is fixed by the code (a constant mapping, a literal loop): nothing to inject.
  const names = exprs.flatMap((e) => (PY_CONST_EXPR_RE.test(e) || PY_PLACEHOLDERS_EXPR_RE.test(e) || PY_QUOTED_IDENT_EXPR_RE.test(e) ? [] : e.replace(/(['"]).*?\1/g, ' ').match(/\b[A-Za-z_]\w*\b/g) ?? []));
  const idents = names.filter((n) => !/^(?:join|len|str|int|map|list|sorted|for|in|if|else|f|self|not|and|or)$/.test(n));
  if (idents.length > 0 && exprs.every((e) => PY_CONST_EXPR_RE.test(e) || PY_PLACEHOLDERS_EXPR_RE.test(e) || PY_QUOTED_IDENT_EXPR_RE.test(e) || PY_CLAUSE_EXPR_RE.test(e) || PY_ASSIGN_LIST_EXPR_RE.test(e)) && idents.every((n) => /placeholder|clause/i.test(n) || pyFixedName(c.source, n, 0, new Set<string>(), c.lineNo))) {
    return { skip: true };
  }
  const constLike = (e: string): boolean => PY_CONST_EXPR_RE.test(e) || PY_PLACEHOLDERS_EXPR_RE.test(e) || PY_QUOTED_IDENT_EXPR_RE.test(e);
  if (exprs.every(constLike)) return { skip: true };
  if (exprs.every((e) => constLike(e) || PY_CLAUSE_EXPR_RE.test(e) || PY_ASSIGN_LIST_EXPR_RE.test(e))) {
    return {
      severity: 'warning',
      title: 'SQL f-string interpolates a table name or clause (check it comes from a fixed list)',
      recommendation:
        'Values belong in parameters (cursor.execute(sql, params)). Table / column names and clause fragments cannot be parameters: pick them from a fixed allowlist (a dict of known tables, a set of sortable columns) and never from request input; psycopg users can use psycopg.sql.Identifier.',
    };
  }
  return pyFstringProof(c, exprs);
}

/** Catalog queries whose rows are table / schema names, not user data. */
const PY_CATALOG_RE = /\b(?:sqlite_master|sqlite_schema|information_schema|pg_catalog|pg_tables|show\s+tables|PRAGMA\s+table_info)\b/i;
const PY_REQUEST_VALUE_RE = /\brequest\b|\breq\b|\bform\b|\bbody\b|\bpayload\b|\bquery_params\b|\bargs\.get|\bget_json|\.json\b|\binput\s*\(|\bargv\b|\bsearch_term\b|\buser_input\b/i;

/**
 * Critical needs proof that a value from the request or a function parameter sits in the SQL text: otherwise the holes are values
 * the code derived itself (a catalog listing, a loop variable, a computed fragment): a warning to check them.
 */
function pyFstringProof(c: RuleContext, exprs: string[]): RuleRefinement | undefined {
  const lines = c.source.split('\n');
  const idents = [...new Set(exprs.flatMap((e) => e.replace(/(['"]).*?\1/g, ' ').match(/\b[A-Za-z_]\w*\b/g) ?? []))].filter(
    (n) => !/^(?:join|len|str|int|float|map|list|sorted|for|in|if|else|f|self|cls|not|and|or|None|True|False|range|format|lower|upper|strip|replace|get|keys|values|items)$/.test(n),
  );
  if (idents.length === 0) return undefined;
  const window = lines.slice(Math.max(0, c.lineNo - 1 - 40), c.lineNo - 1);
  const requestish = (name: string, depth = 0): boolean => {
    const pos = pyParamPosition(c.source, name, c.lineNo);
    if (pos && !(pos.method && pos.index === 0)) return true;
    if (PY_REQUEST_VALUE_RE.test(name)) return true;
    if (depth >= 2) return false;
    for (const l of window) {
      const m = new RegExp(`^\\s*${name}\\s*(?::[^=]+)?=\\s*(.+)$`).exec(l);
      if (!m) continue;
      // `marks = ",".join("?" * len(ids))` only counts the ids; it carries none of their values into the SQL text.
      if (PY_PLACEHOLDERS_EXPR_RE.test(m[1]!.trim()) || PY_PLACEHOLDERS_EXPR_RE.test(m[1]!.replace(/^\s*f?/, '').trim())) return false;
      if (PY_REQUEST_VALUE_RE.test(m[1]!)) return true;
      for (const other of m[1]!.replace(/(['"]).*?\1/g, ' ').match(/\b[a-z_]\w*\b/g) ?? []) if (other !== name && requestish(other, depth + 1)) return true;
    }
    return false;
  };
  const placeholderVar = (n: string): boolean => window.some((l) => {
    const m = new RegExp(`^\\s*${n}\\s*(?::[^=]+)?=\\s*(.+)$`).exec(l);
    return !!m && PY_PLACEHOLDERS_EXPR_RE.test(m[1]!.trim());
  });
  if (idents.every(placeholderVar)) return { skip: true };
  if (idents.some((n) => !placeholderVar(n) && requestish(n))) return undefined;
  // Names read from the database catalog (sqlite_master, information_schema) are identifiers the schema defines.
  const fromCatalog = PY_CATALOG_RE.test(window.join('\n')) && idents.every((n) => new RegExp(`\\bfor\\s+(?:[\\w, ()]*\\b)?${n}\\b|\\b${n}\\s*=`).test(window.join('\n')));
  if (fromCatalog) return { skip: true };
  return {
    severity: 'warning',
    title: 'SQL built with an f-string / format (no request value or function parameter was traced into it)',
    recommendation:
      'Values belong in parameters (cursor.execute(sql, params)). If the interpolated parts are table or column names, pick them from a fixed allowlist; if they carry a value, bind it as a parameter.',
  };
}

/** Text that says the code string comes from outside the project: a request, an upload, a model answer, user input. */
const PY_UNTRUSTED_CODE_RE =
  /\brequest\b|\breq\b|\bflask\b|\bform\b|\bupload|\bllm\b|completion|openai|anthropic|\bgpt\b|\bchat\.|\bmodel\.|\.json\(|get_json|\binput\s*\(|\bbody\b|\bpayload\b|\bargv\b|\bmessage\b|\bprompt\b|\boutput\b|\bresponse\b|\bwebsocket\b|\buser_\w+|\bparams\b/i;

function refinePyExec(c: RuleContext): RuleRefinement | undefined {
  if (!/exec\s*\($/.test(c.match)) return undefined;
  const lines = c.source.split('\n');
  const arg = c.line.slice(c.index + c.match.length);
  const before = lines.slice(Math.max(0, c.lineNo - 1 - 12), c.lineNo - 1).join('\n');
  if (PY_UNTRUSTED_CODE_RE.test(arg) || PY_UNTRUSTED_CODE_RE.test(before)) return undefined;
  // The code string: a literal, or read from a file the project ships (`open(path).read()`, `Path(...).read_text()`, `inspect.getsource`).
  const first = /^\s*(?:compile\s*\(\s*)?([A-Za-z_]\w*|(['"]).*?\2)/.exec(arg);
  if (!first) return undefined;
  if (first[2]) return { severity: 'info', title: 'exec()/eval() of a constant string (no input reaches it)' };
  const name = first[1]!;
  const def = new RegExp(`\\b${name}\\s*=\\s*([^\\n]+)`, 'g');
  let sawOwn = false;
  for (const m of before.matchAll(def)) {
    if (/\.read(?:_text|_bytes)?\s*\(|getsource|__file__|importlib|open\s*\(|^\s*['"]/.test(m[1]!)) sawOwn = true;
    else if (new RegExp(`^${name}\\.replace\\(`).test(m[1]!.trim())) continue;
    else return undefined;
  }
  return sawOwn ? { severity: 'info', title: "exec() of the project's own source file (a loader; critical only if the code came from a request, an upload or a model)" } : undefined;
}


let pyTextCache: { source: string; ranges: Array<[number, number]> } | null = null;

/** Offset ranges of Python comments and string literals (f-strings excluded: their braces hold code). */
function pyTextRanges(source: string): Array<[number, number]> {
  if (pyTextCache?.source === source) return pyTextCache.ranges;
  const ranges: Array<[number, number]> = [];
  const n = source.length;
  let i = 0;
  while (i < n) {
    const ch = source[i]!;
    if (ch === '#') {
      let j = source.indexOf('\n', i);
      if (j < 0) j = n;
      ranges.push([i, j]);
      i = j;
    } else if (ch === '"' || ch === "'") {
      let k = i - 1;
      let prefix = '';
      while (k >= 0 && /[a-zA-Z]/.test(source[k]!) && prefix.length < 3) prefix = source[k--]! + prefix;
      const isF = /f/i.test(prefix);
      const triple = source.startsWith(ch.repeat(3), i);
      const raw = /r/i.test(prefix);
      let j = i + (triple ? 3 : 1);
      while (j < n) {
        const c = source[j]!;
        if (c === '\\' && !raw) {
          j += 2;
          continue;
        }
        if (triple ? source.startsWith(ch.repeat(3), j) : c === ch || c === '\n') break;
        j++;
      }
      const end = Math.min(n, j + (triple ? 3 : 1));
      if (!isF || triple) ranges.push([i, end]);
      i = end;
    } else i++;
  }
  pyTextCache = { source, ranges };
  return ranges;
}

/** The offset sits in a Python comment or string literal (docstring, message text), not in code. */
function inPyTextOrComment(source: string, offset: number): boolean {
  return pyTextRanges(source).some(([a, b]) => offset > a && offset < b);
}


/** Python rules. */
const PY_RULES: LineRule[] = [
  {
    rule: 'py-eval-exec',
    title: 'Use of eval()/exec() (code injection risk)',
    severity: 'critical',
    category: 'security',
    // The builtins only: `session.exec(stmt)`, `cursor.execute(q)`, `def exec(self)` are not code injection.
    // `builtins.exec(code)` IS the builtin, so it is still reported.
    // The leading lookahead keeps the variable-length lookbehind from running at every position (quadratic on long lines).
    re: /(?=eval|exec)(?:(?<![.\w$])|(?<=\bbuiltins\.))(?<!\bdef\s+)(?:eval|exec)\s*\(/,
    exts: PY,
    // exec() of the project's own source (a handler file it loads, a literal) is a loader, not an injection point; critical
    // stays for code that comes from a request, an uploaded file or an LLM answer.
    skip: (c) => inPyTextOrComment(c.source, c.offset), // docstring / comment / message text that mentions exec( or eval(
    refine: (c) => (hasDirectRequestInput(c.line.slice(c.index)) && !isScriptPath(c.relPath) ? provenInjection('eval() / exec() on request input (remote code execution)') : refinePyExec(c)),
    owasp: 'A05:2025',
    cwe: 'CWE-95',
    recommendation: 'Avoid eval()/exec(). Parse data with ast.literal_eval or json.loads and use explicit logic.',
    evidence: true,
  },
  {
    rule: 'py-shell-injection',
    title: 'subprocess with shell=True (command injection)',
    severity: 'critical',
    category: 'security',
    re: /subprocess\.(?:run|call|Popen|check_output|check_call)\s*\([^)]{0,200}shell\s*=\s*True/,
    exts: PY,
    owasp: 'A05:2025',
    cwe: 'CWE-78',
    recommendation: 'Use subprocess with shell=False and an argument list; never pass a built command string to a shell.',
    evidence: true,
  },
  {
    rule: 'py-os-system',
    title: 'os.system() with a built command (command injection)',
    severity: 'critical',
    category: 'security',
    re: /\bos\.(?:system|popen)\s*\([^)]{0,200}(?:\+|%|\.format\(|f["'])/,
    exts: PY,
    owasp: 'A05:2025',
    cwe: 'CWE-78',
    recommendation: 'Replace os.system with subprocess and an argument list; validate inputs against an allowlist.',
    evidence: true,
  },
  {
    rule: 'py-sql-fstring',
    title: 'SQL built with an f-string / format (SQL injection)',
    severity: 'critical',
    category: 'security',
    re: new RegExp(
      ['"', "'"]
        .flatMap((q) => {
          const stmt = `[^${q}\\n]{0,200}\\b(?:select\\b[^${q}\\n]{0,200}\\bfrom|insert\\s+into|update\\s+\\S+\\s+set|delete\\s+from)\\b[^${q}\\n]{0,200}`;
          return [
            // f"... {x}"
            `\\bf${q}${stmt}\\{`,
            // "...".format(x) / "... %s" % x
            `${q}${stmt}${q}\\s*(?:\\.format\\s*\\(|%\\s*[\\w(])`,
          ];
        })
        .join('|'),
      'i',
    ),
    exts: PY,
    owasp: 'A05:2025',
    cwe: 'CWE-89',
    recommendation: 'Use parameterized queries (cursor.execute(sql, params)) instead of building SQL with f-strings/format.',
    evidence: true,
    refine: (c) => (hasDirectRequestInput(c.line) && !isScriptPath(c.relPath) ? provenInjection('SQL query built from request input with an f-string / format (SQL injection)') : refinePySqlFstring(c)),
  },
  {
    rule: 'py-yaml-load',
    title: 'yaml.load without SafeLoader (unsafe deserialization)',
    severity: 'critical',
    category: 'security',
    re: /\byaml\.load\s*\((?![^)\n]{0,120}(?:SafeLoader|Loader\s*=\s*yaml\.SafeLoader))/,
    exts: PY,
    owasp: 'A08:2025',
    cwe: 'CWE-502',
    recommendation: 'Use yaml.safe_load() (or Loader=yaml.SafeLoader). yaml.load can execute arbitrary objects.',
  },
  {
    rule: 'py-pickle-loads',
    title: 'Unpickling untrusted data (deserialization risk)',
    severity: 'warning',
    category: 'security',
    re: /\bpickle\.loads?\s*\(/,
    exts: PY,
    refine: refinePickle,
    owasp: 'A08:2025',
    cwe: 'CWE-502',
    recommendation: 'Never unpickle untrusted data — it can execute code. Use JSON or a signed/safe format.',
  },
  {
    rule: 'py-requests-noverify',
    title: 'TLS verification disabled (verify=False)',
    severity: 'critical',
    category: 'security',
    re: /\bverify\s*=\s*False\b/,
    exts: PY,
    refine: ({ line, relPath }) =>
      /^\s*(?:async\s+)?def\s+\w+\s*\(|^\s*\w+\s*:\s*bool\s*=\s*False\b/.test(line)
        ? { severity: 'info', title: 'TLS verification is a parameter that defaults to off (callers can turn it on)' }
        : /https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])\b/.test(line)
          ? { severity: 'info', title: 'TLS verification disabled for a localhost URL (self-signed development certificate)' }
          : isScriptPath(relPath)
            ? { severity: 'warning', title: 'TLS verification disabled (verify=False) in a developer script' }
            : undefined,
    owasp: 'A04:2025',
    cwe: 'CWE-295',
    recommendation: 'Do not set verify=False on requests; fix the certificate trust chain instead.',
  },
  {
    rule: 'py-flask-debug',
    title: 'Flask debug mode enabled (app.run(debug=True))',
    severity: 'warning',
    category: 'config',
    re: /\.run\s*\([^)]{0,160}debug\s*=\s*True/,
    exts: PY,
    owasp: 'A02:2025',
    cwe: 'CWE-489',
    recommendation: 'Never run with debug=True in production — it exposes the Werkzeug debugger (RCE) and stack traces.',
  },
  {
    rule: 'py-weak-hash',
    title: 'Weak hash algorithm (hashlib.md5/sha1)',
    severity: 'warning',
    category: 'security',
    re: /hashlib\.(?:md5|sha1)\s*\(/,
    exts: PY,
    refine: refineWeakHash,
    owasp: 'A04:2025',
    cwe: 'CWE-327',
    recommendation: 'Use hashlib.sha256+ for integrity and bcrypt/argon2/scrypt for passwords — never MD5/SHA1.',
  },
  {
    rule: 'py-insecure-random',
    title: 'random module used for a security-sensitive value',
    severity: 'warning',
    category: 'security',
    re: /(?:token|secret|otp|nonce|salt|password|key)\s*=\s*[^\n]{0,80}\brandom\.(?:random|randint|choice|getrandbits|randrange)\s*\(/i,
    exts: PY,
    refine: refineInsecureRandom,
    owasp: 'A04:2025',
    cwe: 'CWE-338',
    recommendation: 'Use the secrets module (secrets.token_hex / token_urlsafe) for tokens, salts, and nonces.',
  },
  {
    rule: 'py-mktemp',
    title: 'Insecure temp file via tempfile.mktemp() (race condition)',
    severity: 'warning',
    category: 'security',
    re: /\btempfile\.mktemp\s*\(/,
    exts: PY,
    owasp: 'A04:2025',
    cwe: 'CWE-377',
    recommendation: 'Use tempfile.mkstemp() or NamedTemporaryFile() — mktemp() is vulnerable to a TOCTOU race.',
  },
  {
    rule: 'jwt-hardcoded-secret',
    title: 'JWT signed/verified with a hardcoded secret (anyone can forge login tokens)',
    severity: 'critical',
    category: 'security',
    // jwt.encode(payload, "literal", ...) / jwt.decode(t, key="literal", ...) — plain string literals only (not f-strings).
    re: /\bjwt\.(?:encode|decode)\s*\([^\n[\]]{0,300}?,\s*(?:key\s*=\s*)?(["'])[^"'\n]{3,}\1\s*[,)]/,
    exts: PY,
    beforeSecrets: true,
    owasp: 'A02:2025',
    cwe: 'CWE-798',
    recommendation:
      'Anyone who reads this code can mint valid login tokens for any user. Load the signing key from an environment variable or secret manager (os.environ), use a long random value, and rotate it now — tokens signed with the old key must be treated as forgeable.',
  },
  {
    rule: 'flask-hardcoded-secret-key',
    title: 'Hardcoded Flask/Django SECRET_KEY (anyone can forge sessions)',
    severity: 'critical',
    category: 'security',
    re: /(?:\.secret_key|\[\s*["']SECRET_KEY["']\s*\]|\bSECRET_KEY)\s*=\s*(["'])(?!(?:change[-_ ]?me|your[-_]|<|x{3,}|placeholder)[^"'\n]*\1)[^"'\n]{3,}\1/,
    exts: PY,
    beforeSecrets: true,
    // A key assigned only inside an `if DEBUG:` / `else` of a dev branch (or in a dev / local settings module) is a development default.
    refine: refineDevOnlySecretKey,
    owasp: 'A02:2025',
    cwe: 'CWE-798',
    recommendation:
      'The session-signing key is in source, so anyone who sees the code can forge session cookies and log in as any user. Load it from an environment variable or secret manager, use a long random value, and rotate it now.',
  },
  {
    rule: 'py-jwt-none',
    title: 'JWT configured with the "none" algorithm (signature bypass)',
    severity: 'critical',
    category: 'security',
    re: /algorithms?\s*=\s*\[?\s*['"]none['"]/i,
    exts: PY,
    owasp: 'A02:2025',
    cwe: 'CWE-347',
    recommendation: 'Reject the "none" algorithm; require a strong algorithm and verify signatures (PyJWT: algorithms=["RS256"]).',
  },
];

// A real statement shape (second keyword required), never a bare SELECT/UPDATE word.
const SQL_SHAPE =
  '(?:select\\b(?=[^;\\n]{0,300}\\bfrom\\b)|insert\\s+into\\b|update\\b(?=[^;\\n]{0,300}\\bset\\b)|delete\\s+from\\b)';
const SQL_SIGNAL = '(?:\\$\\{|["\'`]\\s*\\+)';
const SQL_CALL = '(?:\\.(?:query|execute|raw)|\\$?(?:query|execute)RawUnsafe)\\s*(?:<[^>;\\n]{0,60}>)?\\s*\\(';
const SQL_INJECTION_RE = new RegExp(
  [
    // string/template literal that STARTS with a statement, then interpolation/concatenation
    `["'\`]\\s*${SQL_SHAPE}[^;\\n]{0,200}?${SQL_SIGNAL}`,
    // DB call whose literal argument contains a statement anywhere
    `${SQL_CALL}\\s*["'\`][^;\\n]{0,200}?\\b${SQL_SHAPE}[^;\\n]{0,200}?${SQL_SIGNAL}`,
    // continuation line of a multi-line template literal
    `^\\s*(?:select\\b(?=[^;\\n]{0,300}\\bfrom\\b)|insert\\s+into\\b|update\\s+[\\w."\`\\[\\]]+\\s+set\\b|delete\\s+from\\b)[^;\\n]{0,200}?\\$\\{`,
  ].join('|'),
  'i',
);


/** Parameter names of every function in the file (over-inclusive on purpose: a name that may come from a caller counts as input). */
function functionParamNames(source: string): Set<string> {
  const names = new Set<string>();
  const NOT_NAMES = new Set(['string', 'number', 'boolean', 'any', 'unknown', 'void', 'null', 'undefined', 'Promise', 'Array', 'Record', 'Request', 'Response', 'NextRequest', 'NextResponse', 'Partial', 'Readonly', 'Omit', 'Pick', 'Date', 'object']);
  const take = (params: string): void => {
    for (const m of params.matchAll(/[A-Za-z_$][\w$]*/g)) if (!NOT_NAMES.has(m[0]!)) names.add(m[0]!);
  };
  for (const m of source.matchAll(/\bfunction\s*\*?\s*[\w$]*\s*(?:<[^>()]*>)?\(([^)]*)\)/g)) take(m[1]!);
  for (const m of source.matchAll(/\(([^()]*(?:\([^()]*\)[^()]*)*)\)\s*(?::\s*[^=;{]+?)?\s*=>/g)) take(m[1]!);
  for (const m of source.matchAll(/\b([A-Za-z_$][\w$]*)\s*=>/g)) names.add(m[1]!);
  for (const m of source.matchAll(/^\s*(?:(?:async|static|public|private|protected)\s+)*(?!if\b|for\b|while\b|switch\b|catch\b|function\b|return\b)[A-Za-z_$][\w$]*\s*(?:<[^>()]*>)?\(([^)]*)\)\s*(?::\s*[^{;=]+)?\{/gm)) take(m[1]!);
  return names;
}

const INPUT_WORDS_RE = /\b(?:req|request|ctx|event)\b|\bsearchParams\b|\bformData\b|\bprocess\.argv\b|\b(?:params|body|query)\b/;

/** Does `name` hold something that came from outside: a function parameter, or a value built from one or from a request read (a few steps deep)? */
function nameCarriesInput(source: string, name: string, params: Set<string>, depth: number, seen: Set<string>): boolean {
  if (params.has(name)) return true;
  if (depth > 3 || seen.has(name)) return false;
  seen.add(name);
  const n = name.replace(/\$/g, '\\$');
  const feeders: string[] = [];
  for (const m of source.matchAll(new RegExp(`(?:\\b(?:const|let|var)\\s+(?:\\{[^}]*\\b${n}\\b[^}]*\\}|\\[[^\\]]*\\b${n}\\b[^\\]]*\\]|${n})|(?<![\\w$.])${n})\\s*(?::[^=\\n]{1,40})?\\+?=(?!=)\\s*([^;\\n]{0,200})`, 'g'))) feeders.push(m[1]!);
  for (const m of source.matchAll(new RegExp(`(?<![\\w$.])${n}\\.(?:push|unshift|add|set)\\(([^;\\n]{0,200})`, 'g'))) feeders.push(m[1]!);
  for (const m of source.matchAll(new RegExp(`\\bfor\\s*\\(\\s*(?:const|let|var)\\s+(?:\\[[^\\]]*\\b${n}\\b[^\\]]*\\]|\\{[^}]*\\b${n}\\b[^}]*\\}|${n})\\s+(?:of|in)\\s+([^)]{0,200})\\)`, 'g'))) feeders.push(m[1]!);
  for (const m of source.matchAll(new RegExp(`([\\w$.?()\\[\\]]{1,120})\\.(?:forEach|map|filter|flatMap|some|every|reduce)\\(\\s*\\(?\\s*(?:\\[[^\\]]*\\b${n}\\b[^\\]]*\\]|\\{[^}]*\\b${n}\\b[^}]*\\}|${n})\\b`, 'g'))) feeders.push(m[1]!);
  for (const f of feeders) {
    if (INPUT_WORDS_RE.test(f)) return true;
    for (const m of f.matchAll(/(?<![\w$.'"`])([A-Za-z_$][\w$]*)/g)) if (m[1] !== name && nameCarriesInput(source, m[1]!, params, depth + 1, seen)) return true;
  }
  return false;
}

/**
 * Does a value that came from outside reach this SQL string? True when a `${}` hole or `+` operand is a request read, a name
 * built from one, or a function parameter (the caller may pass user input). Anything else (a constant, a value computed from
 * the program's own state) is a pattern with no input shown: the string is built by interpolation, but nobody visible controls it.
 */
function sqlHasVisibleInput(c: RuleContext): boolean {
  const line = c.line;
  if (REQUEST_DATA_RE.test(line)) return true;
  const holes = interpolationsOf(line);
  const exprs: string[] = holes.length > 0 ? holes : [...line.matchAll(/\+\s*([A-Za-z_$][\w$.?[\]]*)|([A-Za-z_$][\w$.?[\]]*)\s*\+\s*['"`]/g)].map((m) => (m[1] ?? m[2])!);
  if (exprs.length === 0) return true; // cannot tell: keep the severity
  const params = functionParamNames(c.source);
  for (const e of exprs) {
    if (INPUT_WORDS_RE.test(e)) return true;
    for (const m of e.matchAll(/(?<![\w$.'"`])([A-Za-z_$][\w$]*)/g)) if (nameCarriesInput(c.source, m[1]!, params, 0, new Set())) return true;
  }
  return false;
}

const PARAMETERIZED_CALL_RE = /\.(?:query|execute|raw|\w+Unsafe)\s*(?:<[^>;\n]{0,60}>)?\s*\(\s*(?:'[^'\n]*'|"[^"\n]*")\s*,/;

/** Env var names that a bundler inlines into client code. */
const CLIENT_ENV_RE = /\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]*/;
const SECRET_WORD = '(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|PASSWORD|ACCESS_TOKEN|AUTH_TOKEN)';
const SECRET_VENDOR = '(?:OPENAI|ANTHROPIC|STRIPE|SENDGRID|TWILIO|RESEND|MAILGUN|GROQ|GEMINI|DEEPSEEK|OPENROUTER|REPLICATE|HUGGINGFACE|MISTRAL|COHERE|AWS|GITHUB)';


/** Names that describe a token (its type, a label, a limit, a URL, an id) rather than hold a secret. */
const PUBLIC_LABEL_NAME_RE = /(?:TOKEN|KEY|SECRET|PASSWORD)_(?:TYPE|NAME|LABEL|HEADER|PREFIX|FIELD|LENGTH|EXPIRY|TTL)$|_(?:URL|URI|ID|ENDPOINT|HOST|ENABLED|MODE)$|MAX_?(?:COMPLETION_)?TOKENS?|TOKENS?_(?:LIMIT|COUNT|MAX)$/;
/** The name is a string argument naming a cookie or a header (`Cookies.set('VITE_X_TOKEN', v)`), not an env read. */
function isNameString(line: string, index: number, match: string): boolean {
  const q = line[index - 1];
  if ((q !== '"' && q !== "'" && q !== '`') || line[index + match.length] !== q) return false;
  const before = line.slice(0, index - 1);
  if (/(?:cookie|header)s?[\w.?]*\(\s*$|(?:cookie|header)s?\s*\[\s*$/i.test(before)) return true;
  // A whole string that is only the name, in a list / map / argument (`['VITE_X_TOKEN', ...]`, `required: 'NEXT_PUBLIC_X_SECRET'`): a name, not an
  // env read, unless it indexes an env object (`import.meta.env['VITE_X']`, `process.env["X"]`).
  return !/\benv\??\.?\[\s*$/.test(before);
}
/** A Remix / React Router resource route: a plain .ts route module that exports a loader or action and renders nothing. */
function isResourceRoute(relPath: string, source: string): boolean {
  return /(?:^|\/)routes\/[^/]+\.[cm]?[jt]s$/.test(relPath) && /\bexport\s+(?:async\s+)?(?:function|const)\s+(?:loader|action)\b|\b(?:LoaderFunctionArgs|ActionFunctionArgs)\b/.test(source);
}
/**
 * A NEXT_PUBLIC_/VITE_ name only leaks when the value is inlined into client code. In a module that only runs on the
 * server (API route, server handler, resource route, worker / edge function) the name is just an env key.
 */
function isServerEnvRead(relPath: string, source: string, line: string, index: number): boolean {
  if (/^\s*['"]use client['"]/m.test(source)) return false;
  if (isServerOnlyModule(relPath, source) || SERVER_PATH_RE.test(relPath) || NON_BROWSER_PATH_RE.test(relPath) || isResourceRoute(relPath, source)) return true;
  // Cloudflare / edge bindings (`context.cloudflare.env.X`, `c.env.X`) exist only on the server side.
  const before = line.slice(0, index);
  if (/(?:\bcloudflare|\bplatform|\blocals\.runtime|\bc|\bctx|\bcontext)\??\.(?:[\w?.]*\.)?env\??\.$/.test(before)) return true;
  // A Worker / Pages Function binding object (`fetch(req, env)`, `onRequest`, `ExecutionContext`).
  return /(?<![\w.])env\??\.$/.test(before) && /\bExecutionContext\b|\bPagesFunction\b|\bonRequest\w*\b|\bfetch\s*\([^)]*\benv\b|\bscheduled\s*\([^)]*\benv\b/.test(source);
}

const SQL_FILE_RE = /\.(?:sql|psql|pgsql)$/i;

const LOG_CALLEE_RE = /(?:^|[^\w$])(?:console\s*\.\s*\w+|(?:logger|log|logging|winston|pino|debug)\s*\.\s*\w+|print|println|printf)\s*$/;
/** The offset sits inside the argument list of a logging call (`console.log('query:', 'SELECT ' + id)`): text that is printed, not run. */
function insideLogCall(source: string, offset: number): boolean {
  let depth = 0;
  let quote = '';
  const stop = Math.max(0, offset - 2500);
  // Walk back to an unbalanced `(`; quotes are tracked from the line start so a `(` inside a string earlier on the line is ignored.
  for (let i = offset - 1; i >= stop; i--) {
    const ch = source[i]!;
    if (ch === '\n') quote = '';
    if (quote) {
      if (ch === quote && source[i - 1] !== '\\') quote = '';
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      // Only treat as a quote when it closes on this line (cheap balance check), otherwise skip it.
      const lineStart = source.lastIndexOf('\n', i) + 1;
      const count = [...source.slice(lineStart, i + 1)].filter((x) => x === ch).length;
      if (count % 2 === 0) quote = ch;
      continue;
    }
    if (ch === ')') depth++;
    else if (ch === '(') {
      if (depth === 0) return LOG_CALLEE_RE.test(source.slice(Math.max(0, i - 40), i));
      depth--;
    }
  }
  return false;
}
const FILE_WRITE_RE = /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|createWriteStream)\s*\(/;

const IDENT_LIST_NAMES = 'keys|columns?|cols|fields|selectColumns|columnNames|setClauses?|assignments|conditions|clauses|whereClauses?|updates|sets';
const CODE_HOLE_RES: RegExp[] = [
  /^this\.(?:get)?(?:table|primaryKey|idColumn|pk|schema|columns?)\w*(?:\(\s*\))?$/i, // this.getTable(), this.tableName, this.getPrimaryKey()
  new RegExp(`^(?:${IDENT_LIST_NAMES})\\.join\\([^)]*\\)$`), // keys.join(', '), conditions.join(' AND ')
  /^\w*(?:placeholders?|whereClause|setClause)\w*$/i, // a clause the code built from `$n` markers
];
/**
 * Every `${}` hole on the line is an identifier the code itself supplies (a class's table / primary-key accessor, a list of column
 * names, a `$n` marker number or a clause built from those), and the file passes its values as `$n` parameters. That is the
 * identifier-interpolation + bound-values pattern of a query builder, not input reaching the SQL text.
 */
function onlyCodeIdentifierHoles(c: RuleContext): boolean {
  if (!/\$\d|\$\$\{/.test(c.source)) return false;
  let any = false;
  for (const m of c.line.matchAll(/\$\{([^{}]*)\}/g)) {
    any = true;
    const expr = m[1]!.trim();
    const marker = c.line[m.index! - 1] === '$'; // `$${i + 1}`: the number of a `$n` parameter marker
    if (marker && /^[\w$\s+\-.()]+$/.test(expr)) continue;
    if (!CODE_HOLE_RES.some((re) => re.test(expr))) return false;
  }
  return any && !/\+\s*["'`]|["'`]\s*\+/.test(c.line);
}

/** `ALTER TABLE x DISABLE ROW LEVEL SECURITY` on this line, and `ALTER TABLE x ENABLE ROW LEVEL SECURITY` for the same table later in the file. */
function rlsReEnabledLater(c: RuleContext): boolean {
  const m = /alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?((?:["`]?[\w$]+["`]?\.)*["`]?[\w$]+["`]?)\s+disable\s+row\s+level\s+security/i.exec(c.line);
  if (!m) return false;
  const bare = (t: string): string => t.replace(/["`]/g, '').split('.').pop()!.toLowerCase();
  const table = bare(m[1]!);
  const after = c.source.slice(c.offset + c.match.length);
  for (const e of after.matchAll(/alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?((?:["`]?[\w$]+["`]?\.)*["`]?[\w$]+["`]?)\s+enable\s+row\s+level\s+security/gi)) {
    if (bare(e[1]!) === table) return true;
  }
  return false;
}

/** Language-agnostic rules (apply to every file). */
const GENERIC_RULES: LineRule[] = [
  {
    rule: 'sql-injection',
    title: 'SQL query built by string concatenation (SQL injection)',
    severity: 'critical',
    category: 'security',
    re: SQL_INJECTION_RE,
    context: 'any', // SQL lives in strings; `skip` checks that the string really interpolates or concatenates
    // db.query('... $1 ...', [`%${x}%`]): the template is a bound parameter, not part of the SQL.
    // A value that is only ever one of the file's own literals (checked against an allowlist, picked from a literal map,
    // chosen by a ternary of literals, or a clause built from literal fragments) cannot carry input.
    skip: (c) =>
      SQL_FILE_RE.test(c.relPath) || // SQL scripts / migrations: dollar-quoted template text and function bodies are not JS / Python string building
      PARAMETERIZED_CALL_RE.test(c.line) ||
      (JS_FAMILY_RE.test(c.relPath) && insideLogCall(c.source, c.offset)) ||
      (c.cc !== null && !sqlStringIsBuilt(c)) ||
      (JS_FAMILY_RE.test(c.relPath) && allInterpolationsLiteralBacked(c.source, c.line)) ||
      (JS_FAMILY_RE.test(c.relPath) && onlyCodeIdentifierHoles(c)) ||
      (JS_FAMILY_RE.test(c.relPath) && allSqlHolesTrusted(c.source, c.line)) ||
      (/\.py$/i.test(c.relPath) && pyConcatAllFixed(c)),
    // Critical only when a value from outside reaches the string (a request read, or a function parameter that a caller can fill);
    // a string built from the program's own constants and state is the same bad habit but nobody visible controls it.
    refine: (c) =>
      !PARAMETERIZED_CALL_RE.test(c.line) && hasDirectRequestInput(c.line) && !isScriptPath(c.relPath)
        ? provenInjection('SQL query built from request input by string concatenation (SQL injection)')
        : JS_FAMILY_RE.test(c.relPath) && FILE_WRITE_RE.test(c.source) && !isSqlCallText(c) && !PARAMETERIZED_CALL_RE.test(c.line)
        ? { severity: 'info', title: 'SQL text generated into a file by a script (nothing is run here; check the generated code)' }
        : JS_FAMILY_RE.test(c.relPath) && (!sqlHasVisibleInput(c) || isReturnedSqlBuilder(c.source, c.line))
        ? { severity: 'warning', title: 'SQL query built by string interpolation (no request-derived value visible: use bound parameters)' }
        : undefined,
    owasp: 'A05:2025',
    cwe: 'CWE-89',
    recommendation:
      'Use parameterized queries / prepared statements (e.g. db.query(sql, [params])) instead of concatenating values into SQL.',
    evidence: true,
  },
  {
    rule: 'debug-enabled',
    title: 'Debug mode enabled',
    severity: 'warning',
    category: 'config',
    re: /\b(?:app\.debug\s*=\s*True|DEBUG\s*=\s*True|debug\s*:\s*true)\b/,
    // A vulture "whitelist" lists names so dead-code detection ignores them (`DEBUG = True  # unused variable`): not a setting.
    // 0.8.1: `debug: true` in an i18next setup or a bundler config (Vite / webpack plugin options) only adds build or console
    // logging; it is not a server debug mode.
    skip: ({ relPath, match }) =>
      /(?:^|\/)\.?(?:vulture|deadcode)[\w.-]*(?:whitelist|ignore)[\w.-]*\.py$|(?:^|\/)\.?(?:whitelist|vulture)[\w.-]*\.py$/i.test(relPath) ||
      (/^debug\s*:/.test(match) && BUILD_OR_I18N_CONFIG_RE.test(relPath)),
    owasp: 'A02:2025',
    cwe: 'CWE-489',
    recommendation:
      'Disable debug mode in production — it leaks stack traces and internal details to attackers.',
  },
  {
    rule: 'rls-disabled',
    title: 'Row-Level Security disabled (broken access control)',
    severity: 'critical',
    category: 'security',
    re: /disable\s+row\s+level\s+security/i,
    // In .sql files the migration replay (analysis/rls.ts) reports this from the FINAL state, so a
    // disable that a later migration reverts is not flagged; keep the line rule for SQL in code.
    // In JS/TS only SQL handed to the database (query/raw/execute/sql``) counts: JSX prose and blog-post
    // templates that talk about the statement are not code.
    context: 'any',
    skip: (c) => /\.sql$/i.test(c.relPath) || (c.cc !== null && !isSqlCallText(c)),
    // A cleanup / maintenance script that turns RLS off for a table and later turns it back on for the same table is a temporary
    // switch, not a table left open.
    refine: (c) =>
      rlsReEnabledLater(c)
        ? { severity: 'info', title: 'Row-Level Security switched off temporarily in a script that turns it back on' }
        : undefined,
    owasp: 'A01:2025',
    cwe: 'CWE-285',
    recommendation:
      'Keep RLS enabled and define policies instead of disabling it — without RLS any authenticated user can read/write every row.',
    evidence: true,
  },
  {
    rule: 'supabase-service-role',
    title: 'Supabase service_role key used in application code (bypasses RLS)',
    severity: 'warning',
    category: 'security',
    re: /service_role/i,
    // Server-only modules (server-only import, API routes, edge functions, Python) are the right place
    // for this key; still flag it if the name is exposed to the client bundle via NEXT_PUBLIC_/VITE_.
    // A .sql file naming the service_role ROLE (`to service_role` in a policy or grant) is not a key.
    // Prose that merely mentions the role ("never expose the service_role key") is not a use of the key; identifiers,
    // env var names and a string that is exactly a name or the role value are kept.
    context: 'any',
    // Generated Supabase types (`is_service_role: { Args ... }`) and server apps / server modules by path
    // (`lib/supabase/server.ts`, `apps/api-server/`) are not a client exposure either.
    skip: ({ relPath, source, line, span }) =>
      /\.sql$/i.test(relPath) ||
      isProseText(span) ||
      SUPABASE_TYPES_FILE_RE.test(relPath) ||
      (!CLIENT_ENV_RE.test(line) &&
        (isServerOnlyModule(relPath, source) ||
          SERVER_PATH_RE.test(relPath) ||
          isTestPath(relPath) ||
          isScriptPath(relPath) ||
          isCliScript(relPath, source) ||
          NON_BROWSER_PATH_RE.test(relPath) ||
          isEnvValidationFile(relPath, source))),
    // A service_role key behind a NEXT_PUBLIC_/VITE_ name is inlined into the public bundle: that is a leak, not a review item.
    // Otherwise it only matters in code that is bundled for the browser (a 'use client' file, a Vite module); an unprefixed env
    // read (`process.env.SUPABASE_SERVICE_ROLE_KEY`) is never inlined by Next or Vite, so a file we cannot place is only info.
    refine: ({ line, relPath, source }) => {
      if (CLIENT_SERVICE_ROLE_RE.test(line)) {
        return { severity: 'critical', title: 'Supabase service_role key exposed to the browser through a public environment variable' };
      }
      if (isBrowserModule(relPath, source)) return undefined;
      return {
        severity: 'info',
        title: 'Supabase service_role key referenced in a module that does not look browser-bundled (check that no client component imports it)',
      };
    },
    owasp: 'A01:2025',
    cwe: 'CWE-269',
    recommendation:
      'The service_role key bypasses Row-Level Security. Use it only in trusted server-side code (never in client/browser bundles), and prefer the anon key + RLS policies for user-facing access.',
  },
  {
    rule: 'next-public-secret',
    title: 'Secret exposed to the browser through a NEXT_PUBLIC_/VITE_ environment variable',
    severity: 'critical',
    category: 'security',
    re: new RegExp(
      `\\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*(?:${SECRET_WORD}|${SECRET_VENDOR}_[A-Z0-9_]*(?:API_KEY|KEY|TOKEN))[A-Z0-9_]*`,
    ),
    context: 'any',
    // Publishable / anon / site keys, analytics ids and DSNs are public by design.
    skip: ({ match, span, line, index, relPath, source }) =>
      PUBLIC_BY_DESIGN_RE.test(match.replace(CLIENT_PREFIX_RE, '')) ||
      isProseText(span) ||
      isCommentedAt(line, index) ||
      isTypeOnlyDeclaration(relPath, line) ||
      PUBLIC_LABEL_NAME_RE.test(match) ||
      isNameString(line, index, match) ||
      isServerEnvRead(relPath, source, line, index),
    // Proof is a name that says secret / private key / service role / password / a vendor API key; a bare `..._ACCESS_TOKEN` may be a public client token.
    // A Mapbox access token (`pk.` public token) is public by design, restricted by URL in the Mapbox dashboard: info, unless the name says secret.
    refine: ({ match }) =>
      /MAPBOX/.test(match) && !/SECRET|PRIVATE|PASSWORD|(?:^|_)SK(?:_|$)/.test(match)
        ? { severity: 'info', title: 'Mapbox access token in a public environment variable (public by design: restrict it by URL in the Mapbox dashboard)' }
        : /SECRET|PRIVATE_KEY|SERVICE_ROLE|PASSWORD|API_KEY|_KEY$/.test(match)
        ? { proven: true }
        : undefined,
    owasp: 'A02:2025',
    cwe: 'CWE-200',
    recommendation:
      'Variables with a NEXT_PUBLIC_/VITE_/REACT_APP_ prefix are inlined into the public JavaScript bundle, so anyone can read this value. Keep the secret in a server-only variable (no prefix) and call the service from an API route or server action; rotate the exposed key.',
  },
  {
    rule: 'insecure-http-url',
    title: 'Insecure http:// URL (cleartext transport)',
    severity: 'info',
    category: 'security',
    re: /["'`]http:\/\/(?!localhost|127\.0\.0\.1|0\.0\.0\.0|www\.w3\.org|schemas?\.)[a-z0-9.-]+/i,
    context: 'any', // the match starts at the opening quote of a string
    // 0.8.1: tests and translation files never ship a request over that URL, and a namespace IRI (JSON-LD `@context`,
    // `xmlns=`, a WebFinger `rel`) is an identifier that is never fetched. 489 of the 489 reviewed hits in the polyglot benchmark.
    skip: ({ relPath, line, index }) => isTestPath(relPath) || isTestishFileName(relPath) || I18N_PATH_RE.test(relPath) || isNamespaceIri(line, index) || isUnroutableHost(line, index),
    owasp: 'A02:2025',
    cwe: 'CWE-319',
    recommendation:
      'Use https:// for any non-local endpoint so credentials and data are not sent in cleartext.',
    evidence: true,
  },
];

/** `http://link-to-app`, `http://supabase_kong:8000`: a bare internal or placeholder name (no dot), not an endpoint on the internet. */
function isUnroutableHost(line: string, index: number): boolean {
  const host = /^http:\/\/([^/\s"'`:?#$]+)(?=$|[/\s"'`:?#])/.exec(line.slice(index + 1))?.[1];
  return host !== undefined && !host.includes('.');
}

/** Translation / locale files: UI text, not code that makes requests. */
const I18N_PATH_RE = /(?:^|\/)(?:lang|langs|locale|locales|i18n|l10n|translations?|intl)\/|\.(?:po|pot|xlf|xliff|arb)$/i;
/** Bundler / build-tool configs and i18n setup modules (JS family). */
const BUILD_OR_I18N_CONFIG_RE = /(?:^|\/)(?:vite|webpack|rollup|esbuild|tsup|rspack|babel|vitest|jest|playwright|astro|svelte|nuxt|quasar|electron\.vite)\.config\.[cm]?[jt]s$|(?:^|\/)i18n(?:ext)?(?:[./-][\w.-]*)?\.[cm]?[jt]sx?$|(?:^|\/)i18n\/[^/]+\.[cm]?[jt]sx?$/i;
/** Hosts that publish RDF / XML vocabularies: their http:// IRIs are names, never fetched. */
const VOCAB_HOST_RE = /^(?:purl\.org|ostatus\.org|activitystrea\.ms|schema\.org|ogp\.me|xmlns\.com|rdfs\.org|www\.sitemaps\.org|docs\.oasis-open\.org|webfinger\.net|nodeinfo\.diaspora\.software|json-schema\.org|cv\.iptc\.org|www\.opengis\.net|ns\.adobe\.com|creativecommons\.org|joinmastodon\.org|www\.iana\.org\/assignments|search\.yahoo\.com\/mrss)(?:[\/:#]|$)/i;
/** Is the http:// URL starting after the quote at `index` a namespace IRI rather than an address the app talks to? */
export function isNamespaceIri(line: string, index: number): boolean {
  const url = /^http:\/\/[^\s"'`<>]*/.exec(line.slice(index + 1))?.[0] ?? '';
  const rest = url.slice('http://'.length);
  if (/#$/.test(url) || /\/ns(?:[#/]|$)/.test(rest) || VOCAB_HOST_RE.test(rest)) return true;
  const before = line.slice(0, index);
  return /(?:xmlns(?::[\w-]+)?\s*=\s*|["']?(?:@context|@id|@type|@vocab|\$schema|rel)["']?\s*(?:=>|:|=)\s*)$/.test(before);
}

export const LINE_RULES: LineRule[] = [...JS_RULES, ...PY_RULES, ...GENERIC_RULES];
