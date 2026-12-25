/**
 * Routes that change data (or serve /admin) with no auth check.
 *
 * Pure, no I/O. Starts from the parser's route graph (`guarded` = router-level or
 * per-route auth middleware was seen) and then looks at the handler's own source
 * for in-handler checks the graph cannot see: FastAPI `Depends(...)`, Flask
 * `@login_required`, `getServerSession()`, `auth()`, `requireAuth(...)` and the like.
 *
 * Low false positives first:
 *  - DELETE and /admin routes always count (critical).
 *  - POST/PUT/PATCH only count (warning) when the project uses auth somewhere —
 *    a public demo with no auth at all is not "missing" a check on one route.
 *  - Public-by-design POST paths (login, signup, webhooks, contact, …) are skipped.
 */
import type { Route } from '../types';
import { comparesSecretEnv } from './vuln/secretCompare';
import { callsImportedGate } from './gateNames';
import { destructiveAdminWrite, privilegedColumnWrite } from './vuln/routeDestructive';
import { EARLY_EXIT_RE, IDENTITY_SOURCE_RE, blankStrings, hasBeforeRequestGuard, hasEarlierGuardUse, helperGuardKind, mountGuarded } from './guardResolve';
import { neutralisePassThrough } from '../parser/passThrough';

export interface UnauthRoute {
  route: Route;
  severity: 'critical' | 'warning' | 'info';
  reason: 'admin' | 'delete' | 'mutating';
  /** Middleware requires a signed-in user for this path, but no admin / role check was seen. */
  signedInOnly?: boolean;
  /** The route only touches tables whose RLS policies are admin-only (`is_admin()`), so the database backstops it. */
  rlsBacked?: string[];
  /** The project has no authentication model at all and looks like a local / desktop tool: capped at a warning. */
  noAuthApp?: boolean;
  /** A guard-looking helper or mount is involved but could not be resolved: the route is probably guarded, so it is only info. */
  unresolvedGuard?: boolean;
  /** Warning only: no guard was found in this handler, but an auth model exists elsewhere, so a wrapper, middleware or layout may guard it. */
  guardUnseen?: boolean;
  /** Proof: a service-role / admin client deletes or changes rows picked by a request-supplied id and nothing looks at the caller. Critical. */
  destructiveAdmin?: boolean;
  /** Proof: credits / balance / plan are changed for an id the request supplies and nothing looks at the caller. Critical. */
  privilegedWrite?: boolean;
  /** The handler reads the session / account cookie itself and rejects callers without it: info (its own check, a shape we do not model). */
  cookieSession?: boolean;
  /** Proof: the handler takes the caller's identity from a request header any client can set (`x-user-id`) and nothing verifies it. Critical. */
  identityHeader?: string;
  /** A logout / sign-out route: it only ends the caller's own session, so no sign-in check is needed (info). */
  logout?: boolean;
}

export interface RouteAuthOptions {
  /** Table (lower-case name) -> the commands (select / insert / update / delete) whose every RLS policy requires an admin check. */
  adminOnlyTables?: Map<string, Set<string>>;
  /** No authentication model anywhere and the app looks like a local / desktop tool (decided by the caller). */
  noAuthLocalApp?: boolean;
}

/** A Next.js route file that only re-exports a Hono app's handler (`export { handler as GET, ... }`). */
function isHonoMount(src: string | undefined): boolean {
  if (!src) return false;
  return /hono\/vercel|@hono\/(?:vercel|node-server)/.test(src) && /\bhandle\s*\(/.test(src) && /export\s*\{[^}]*\bas\s+(?:GET|POST|PUT|PATCH|DELETE|ALL)\b/.test(src);
}

/** Some Hono app in the project mounts an auth / session middleware (`app.use(...session...)`, a guard call). */
function honoAppUsesAuth(sources: Map<string, string>): boolean {
  for (const src of sources.values()) {
    if (!/new\s+(?:OpenAPI)?Hono\b|\bHono\s*[<(]/.test(src)) continue;
    if (/\.use\s*\([^)]{0,200}(?:session|auth|jwt|bearer|api-?key)/i.test(src) || GUARD_RE.test(src) || EXTRA_GUARD_RE.test(src)) return true;
  }
  // Middleware defined in its own module and attached per route: `app.get('/x', withRequireSession, ...)`.
  return [...sources.values()].some((src) => /\bcreateMiddleware\s*\(/.test(src) && /(?:session|auth|jwt|bearer|api-?key)/i.test(src));
}

const FROM_TABLE_RE = /\.from\s*\(\s*(?:(["'`])([\w.]+)\1|([A-Za-z_$][\w$.]*))\s*\)/g;

/** Tables a handler reads or writes through `.from('t')` / `.from(Tables.T)`, constants resolved from the project sources. */
function tablesOf(text: string, sources: Map<string, string>): string[] | null {
  const out = new Set<string>();
  FROM_TABLE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = FROM_TABLE_RE.exec(text)) !== null) {
    if (m[2]) {
      out.add(m[2].split('.').pop()!.toLowerCase());
      continue;
    }
    const member = m[3]!.split('.').pop()!;
    const re = new RegExp(`\\b${member.replace(/\$/g, '\\$')}\\b\\s*[:=]\\s*(["'\`])([\\w]+)\\1`);
    let found: string | null = null;
    for (const src of sources.values()) {
      const c = re.exec(src);
      if (c) {
        found = c[2]!.toLowerCase();
        break;
      }
    }
    if (!found) return null;
    out.add(found);
  }
  return out.size ? [...out] : null;
}

const MUTATING = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
export const ADMIN_PATH_RE = /(?:^|\/)admin(?:$|[/_-])/i;
const PUBLIC_POST_RE =
  /(?:^|\/)(?:log-?in|log-?out|sign-?in|sign-?up|sign-?out|register|auth|oauth|token|refresh|session|webhooks?|callback|contacts?|feedback|(?:un)?subscribe|newsletter|waitlist|track(?:ing)?|beacon|analytics|collect|unsubscribe|signup|forgot[-_]?password|reset[-_]?password|verify|calculate|quote|estimate|simulate|preview|health|graphql|(?:re)?captcha|\[\.\.\.nextauth\])(?:$|[/_.-])/i;

/** `password-recovery` / `reset-password` style names for the signed-out "forgot my password" flow. */
const PUBLIC_RECOVERY_RE = /(?:^|\/)(?:password[-_]?(?:recovery|reset)|recover[-_]?password)(?:$|[/.])/i;
/** `/users/:id/password-reset` acts on somebody's account: not the signed-out flow. */
const ACCOUNT_PARAM_BEFORE_RE = /\/(?::\w+|\{\w+\}|\[\w+\])\/(?:.*\/)?(?:password[-_]?(?:recovery|reset)|recover[-_]?password)/i;

/** In-handler guard calls and decorators the route graph does not model. */
const GUARD_RE = new RegExp(
  [
    '\\bDepends\\s*\\(',
    '\\bSecurity\\s*\\(',
    '@\\w*(?:login|auth|jwt|token|permission|admin)_required\\b',
    '@(?:requires_auth|authenticated|permission_classes)\\b',
    '\\bpermission_classes\\s*=\\s*[\\[(][^\\])]*(?:IsAuthenticated|IsAdminUser|DjangoModelPermissions)',
    '\\bLoginRequiredMixin\\b|\\bPermissionRequiredMixin\\b|\\bUserPassesTestMixin\\b',
    '\\bgetServerSession\\s*\\(',
    '\\bgetServerAuthSession\\s*\\(',
    '\\bauth\\s*\\(\\s*\\)',
    '\\bcurrentUser\\s*\\(',
    '\\bgetUser\\s*\\(',
    '\\bgetSession\\s*\\(',
    '\\bverifyToken\\s*\\(',
    '\\bjwt\\.verify\\s*\\(',
    '\\b(?:require|ensure|check|with)(?:Auth|Admin|User|Login|Session|Role|Permission|Capability|Scope|Access)\\w*\\b',
    '\\bisAuthenticated\\b',
    '\\bauthenticate\\w*\\b',
    '\\bcurrent_user\\b',
    '\\breq\\.(?:user|auth|session\\.user)\\b',
    '\\brequest\\.user\\b',
    // Shared-secret / API-key checks: reading an auth or secret header in the handler (`x-admin-secret`, `authorization`).
    '\\.headers\\.get\\(\\s*[\'"](?:authorization|x-[\\w-]*(?:secret|api-?key|token|auth)[\\w-]*)[\'"]\\s*[,)]',
    '\\bgetAuth\\w*\\s*\\(',
    '\\bverify\\w*(?:Auth|Admin|Secret|Signature|Session|Token|Key)\\w*\\s*\\(',
    '\\bisAdmin\\w*\\s*\\(',
    // A helper that checks a shared secret / cron key / token for the request: `isAuthorized(req)`, `isDrainAuthenticated(req)`, `authorizeCron(req)`.
    "\\b(?:is|has|check|assert|validate|authori[sz]e)\\w*(?:Authori[sz]ed|Authenticated|Authori[sz]e|Secret|Cron|JobKey|ApiKey|Signature)\\w*\\s*\\(",
    '\\bget(?:Caller|CurrentUser|SessionUser|AuthenticatedUser)\\w*\\s*\\(',
    // Route / page wrappers: <ProtectedRoute>, <RequireAuth>, <AuthGuard>, withAuth(Page), withPageAuthRequired(...).
    '<\\s*(?:Protected|Private|Auth|Require|Guard|Admin)\\w*(?:Route|Auth|Guard|Gate|Wrapper|Only)?\\b',
    '\\bwith(?:Page)?Auth\\w*\\s*\\(',
    '\\bwithPageAuthRequired\\b',
    '\\b(?:Protected|Private)Route\\b',
    '\\b(?:Require|Auth)(?:Auth|Guard)\\b',
  ].join('|'),
);

/**
 * More guard spellings, trusted only INSIDE a handler or a layout (they are too loose to prove the project has auth at all):
 * `requireModerator(...)`, `requireMobileClient(...)`, `<AdminAuthGuard>`, `verifyAuthToken(...)`, `protect(...)`, `ensureLoggedIn`.
 */
const EXTRA_GUARD_RE = new RegExp(
  [
    '\\b(?:require|assert)(?:Admin|Moderator|Staff|Auth|User|Role|Mobile|Service|Session|Client|Caller|Org|Member|Owner)\\w*\\s*\\(',
    '\\b(?:Admin|Auth|Role|Permission)Guard\\b',
    '\\bverif(?:y|icar)\\w*(?:Token|Jwt|JWT|Auth)\\w*\\s*\\(',
    '\\b(?:protect|authorize|authorise)\\w*\\s*\\(|\\bensureLoggedIn\\b|\\bcheckPermission\\w*\\s*\\(|\\bassertAdmin\\w*\\s*\\(',
    // Handler wrappers: authenticated(handler), authed(handler), withGuard(handler), Auth.js `export const POST = auth(async (req) => ...)`.
    '\\b(?:authenticated|authed|withGuard\\w*|withRoles?\\w*|withPermissions?\\w*|protectedRoute|protectedProcedure)\\s*\\(|=\\s*auth\\s*\\(\\s*(?:async\\b|\\()',
  ].join('|'),
);

/** Max lines of handler source (from the route line) to inspect for in-handler guards. */
const HANDLER_WINDOW = 40;
/** The start of the next route declaration: the current handler ends before it. */
const ROUTE_START_RE =
  /^\s*(?:@[\w.]+\.(?:get|post|put|patch|delete|route|api_route)\s*\(|(?:app|router|api|server|\w+Router)\.(?:get|post|put|patch|delete|all|route)\s*\()/i;

/**
 * Line range [from, to) of the route's handler: its decorators, then until the next route
 * declaration (at most `window` lines from the route line). `line` is 1-based.
 */
export function handlerRange(line: number, lines: string[], window = HANDLER_WINDOW): [number, number] {
  const start = line - 1;
  let from = start;
  while (from > 0 && /^\s*@/.test(lines[from - 1]!)) from--;
  let to = start + 1;
  // Skip decorator lines that belong to this same handler, then stop at the next route.
  while (to < lines.length && /^\s*@/.test(lines[to]!)) to++;
  while (to < lines.length && to - start < window && !ROUTE_START_RE.test(lines[to]!)) to++;
  return [from, to];
}

/** Source lines of the route's handler: its decorators, then until the next route declaration. */
function handlerSource(route: Route, source: string): string {
  const lines = source.split('\n');
  const [from, to] = handlerRange(route.line!, lines);
  return lines.slice(from, to).join('\n');
}

/** FastAPI dependency aliases that authenticate: `CurrentUser = Annotated[User, Depends(get_current_user)]`. */
const ANNOTATED_ALIAS_RE = /^([A-Za-z_]\w*)\s*(?::\s*[\w.]+\s*)?=\s*Annotated\s*\[[^\n]*?\b(?:Depends|Security)\s*\(\s*([\w.]+)/gm;
const AUTH_DEP_NAME_RE = /(?:current|auth|user|login|token|session|verify|require|admin|owner|member|account|principal|business|tenant|org)/i;

export function authAliases(sources: Map<string, string>): Set<string> {
  const out = new Set<string>();
  for (const [file, src] of sources) {
    if (!/\.py$/i.test(file) || !src.includes('Annotated')) continue;
    ANNOTATED_ALIAS_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = ANNOTATED_ALIAS_RE.exec(src)) !== null) {
      const dep = m[2]!.split('.').pop()!;
      if (AUTH_DEP_NAME_RE.test(dep) && !/^(?:get_)?(?:db|session|settings|config)$/i.test(dep)) out.add(m[1]!);
    }
  }
  return out;
}

/** The route's handler text (whole file for file-based routes). */
function handlerText(route: Route, source: string): string {
  return !route.line || /(?:^|\/)route\.[jt]sx?$/.test(route.file) || /(?:^|\/)pages\/api\//.test(route.file) ? source : handlerSource(route, source);
}

const GONE_STATUS_RE = /\bstatus(?:Code)?\s*[:(=]\s*(?:410|404|501)\b|\bsendStatus\s*\(\s*(?:410|404|501)\b|\.status\s*\(\s*(?:410|404|501)\s*\)|\b(?:HTTPException|abort)\s*\(\s*(?:status_code\s*=\s*)?(?:410|404|501)\b|,\s*(?:410|501)\s*\)|\.(?:code|status)\s*\(\s*(?:410|404|501)\b|\bwriteHead\s*\(\s*(?:410|404|501)\b|\b(?:gone|not[ _-]implemented)\b/i;
const GONE_WORK_RE = /\.(?:insert|update|upsert|create|remove|destroy|save|delete(?:One|Many|ById)|findByIdAnd\w+)\w*\s*\(|(?<!\b(?:router|app|api|server|Router))\.delete\s*\(|\bfetch\s*\(|\.rpc\s*\(|\b(?:exec|spawn|writeFile\w*|unlink|sendMail)\b/;

/** A handler that only reports "gone / not implemented" (410, 404, 501): no data is read or changed, so there is nothing to protect. */
function isGoneStub(text: string): boolean {
  return GONE_STATUS_RE.test(text) && !GONE_WORK_RE.test(text);
}

function handlerHasGuard(route: Route, source: string | undefined, aliases: Set<string> = new Set()): boolean {
  if (!source) return false;
  if (aliases.size > 0 && /\.py$/i.test(route.file) && route.line) {
    const text = handlerSource(route, source);
    for (const a of aliases) if (new RegExp(`:\\s*${a}\\b`).test(text)) return true;
  }
  // Next.js route handlers / API pages, or no line info: the whole file is the handler module.
  if (!route.line || /(?:^|\/)route\.[jt]sx?$/.test(route.file) || /(?:^|\/)pages\/api\//.test(route.file)) {
    return GUARD_RE.test(source) || EXTRA_GUARD_RE.test(source) || comparesSecretEnv(source);
  }
  const text = handlerSource(route, source);
  return GUARD_RE.test(text) || EXTRA_GUARD_RE.test(text) || comparesSecretEnv(text);
}

const MIDDLEWARE_FILE_RE = /^(?:src\/)?(?:middleware|proxy)\.[cm]?[jt]s$/;
const ROUTE_MATCHER_RE = /\b(?:const|let)\s+(\w+)\s*=\s*createRouteMatcher\s*\(\s*\[([^\]]{0,2000})\]/g;
const MIDDLEWARE_ENFORCES_RE = /\.protect\s*\(|redirect\s*\(|status\s*:\s*40[13]|sessionClaims|\brole\b|has\s*\(\s*\{/;

/** Clerk/path-to-regexp style matcher ('/admin(.*)', '/dashboard/:path*') as a regex; anything else matches literally. */
function matcherPattern(pat: string): RegExp | null {
  if (!pat.startsWith('/')) return null;
  const re = pat.replace(/[.+?^${}|[\]\\]/g, (c) => (c === '.' ? '\\.' : `\\${c}`)).replace(/\\\(\\\.\*\\\)|\(\\\.\*\)/g, '.*').replace(/:\w+\*/g, '.*').replace(/:\w+/g, '[^/]+');
  try {
    return new RegExp(`^${re}$`);
  } catch {
    return null;
  }
}

/**
 * Clerk "protect everything except the public routes": `if (!isPublicRoute(req)) await auth.protect()`. Returns the
 * public patterns (every other path requires a signed-in user), or null when the middleware has no such rule.
 */
export function nextMiddlewarePublicOnly(sources: Map<string, string>): RegExp[] | null {
  for (const [file, src] of sources) {
    if (!MIDDLEWARE_FILE_RE.test(file)) continue;
    ROUTE_MATCHER_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = ROUTE_MATCHER_RE.exec(src)) !== null) {
      const name = m[1]!;
      if (!/public|ignored|open|unprotected/i.test(name)) continue;
      const neg = new RegExp(`!\\s*${name}\\s*\\([^)]*\\)\\s*\\)?\\s*(?:\\{|&&)?[\\s\\S]{0,300}?\\bauth(?:\\(\\s*\\))?\\.protect\\s*\\(`);
      if (!neg.test(src)) continue;
      const pats: RegExp[] = [];
      for (const lit of m[2]!.matchAll(/['"`]([^'"`]{1,200})['"`]/g)) {
        const re = matcherPattern(lit[1]!);
        if (re) pats.push(re);
      }
      return pats;
    }
  }
  return null;
}

/**
 * Next.js middleware guards (Clerk `createRouteMatcher(['/admin(.*)'])` used with `auth.protect()` / a role check /
 * a redirect): the URL patterns it protects, as regexes. Public-route matchers (`isPublicRoute`) are not guards.
 */
export function nextMiddlewareGuards(sources: Map<string, string>): RegExp[] {
  const out: RegExp[] = [];
  for (const [file, src] of sources) {
    if (!MIDDLEWARE_FILE_RE.test(file) || !MIDDLEWARE_ENFORCES_RE.test(src)) continue;
    ROUTE_MATCHER_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = ROUTE_MATCHER_RE.exec(src)) !== null) {
      const name = m[1]!;
      if (/public|ignored|open|unprotected/i.test(name) || !/admin|protect|private|auth|dashboard|secure|member|user|app/i.test(name)) continue;
      if (!new RegExp(`\\b${name}\\s*\\(`).test(src.slice(m.index + m[0].length))) continue;
      for (const lit of m[2]!.matchAll(/['"`]([^'"`]{1,200})['"`]/g)) {
        const re = matcherPattern(lit[1]!);
        if (re) out.push(re);
      }
    }
  }
  return out;
}

/** A layout / middleware body that checks who the caller is and sends the rest away. */
const LAYOUT_ENFORCES_RE = /\b(?:redirect|permanentRedirect|notFound|unauthorized|forbidden)\s*\(|NextResponse\.redirect\s*\(|status\s*:\s*40[13]|\brouter\.(?:replace|push)\s*\(\s*['"`]\/(?:login|sign-?in|auth)|\bif\s*\(\s*!\s*(?:user|session|currentUser|isAuthenticated|authenticated|token)\b[^)]*\)\s*(?:\{\s*)?(?:return|throw)\b|\bredirectTo\s*\(|<\s*Navigate\b[^>]*\bto\s*=\s*["'{`]+\/?(?:login|sign-?in|auth)/;
const LAYOUT_WRAPPER_RE = /<\s*(?:Protected|Private|Auth|Require|Guard)\w*(?:Route|Auth|Guard|Gate|Wrapper)\b|<\s*\w*(?:Admin|Auth|Role|Permission)\w*Guard\b|\bwith(?:Page)?Auth\w*\s*\(|\b(?:Protected|Private)Route\b/;
const LAYOUT_IDENTITY_RE = /\bauth\s*\(|\bgetSession\b|\bgetServerSession\b|\bgetUser\b|\bcurrentUser\b|\bgetToken\b|\bsession\b|\bsupabase\.auth\b|\brequire(?:Auth|Admin|User|Session)\w*\s*\(|\bcookies\s*\(\s*\)|\bverify\w*\s*\(/;

/**
 * Next.js App Router pages are wrapped by every `layout.tsx` on their path: a layout that reads the session and redirects
 * covers each `page.tsx` below it (route groups such as `(admin)` included). Route handlers (`route.ts`) are NOT wrapped.
 */
function coveredByAuthLayout(file: string, sources: Map<string, string>): boolean {
  if (!/(?:^|\/)page\.[jt]sx?$/.test(file)) return false;
  const parts = file.split('/');
  const appAt = parts.lastIndexOf('app');
  if (appAt < 0) return false;
  for (let i = parts.length - 1; i > appAt; i--) {
    const dir = parts.slice(0, i).join('/');
    for (const ext of ['tsx', 'jsx', 'ts', 'js']) {
      const src = sources.get(`${dir}/layout.${ext}`);
      if (src && LAYOUT_ENFORCES_RE.test(src) && (LAYOUT_IDENTITY_RE.test(src) || GUARD_RE.test(src) || EXTRA_GUARD_RE.test(src))) return true;
      // A layout that wraps its children in an auth component (<ProtectedRoute>, <AuthGuard>, withAuth).
      if (src && LAYOUT_WRAPPER_RE.test(src)) return true;
    }
  }
  return false;
}

/**
 * URL prefixes a root middleware sends unauthenticated callers away from, written without a matcher helper
 * (`pathname.startsWith('/admin')`, `config.matcher: ['/admin/:path*']`). Requires an identity check and a redirect / 401 in the file.
 */
function plainMiddlewareGuards(sources: Map<string, string>): RegExp[] {
  const out: RegExp[] = [];
  for (const [file, src] of sources) {
    if (!MIDDLEWARE_FILE_RE.test(file)) continue;
    // next-auth's `withAuth(...)` / `export { default } from 'next-auth/middleware'` / Auth.js `auth` as middleware: the matcher lists what it protects.
    const authLib = /next-auth\/middleware|\bwithAuth\s*\(|\bauthMiddleware\s*\(|export\s*\{\s*auth\s+as\s+middleware\s*\}|export\s+default\s+auth\b/.test(src);
    if (!authLib) {
      if (!LAYOUT_ENFORCES_RE.test(src) || !LAYOUT_IDENTITY_RE.test(src)) continue;
      // Maintenance / locale / rewrite middleware is not an auth check: it must read a token, session or user.
      if (!/\bgetToken\b|\bsession\b|\bauth\s*\(|\bgetUser\b|\bjwtVerify\b|\bverify\w*\s*\(|\bcookies(?:\(\))?\.get\(\s*['"`][\w.-]*(?:token|session|auth|jwt|sb-)|\bheaders\.get\(\s*['"`]authorization/i.test(src)) continue;
    }
    // `const protectedRoutes = ['/admin', '/account']` checked with `.some((p) => pathname.startsWith(p))`.
    for (const arr of src.matchAll(/\b(?:const|let|var)\s+\w*(?:protect|private|secure|restrict|guard|admin|auth|member|dashboard)\w*\s*(?::[^=]+)?=\s*\[([^\]]{0,600})\]/gi)) {
      for (const lit of arr[1]!.matchAll(/['"`](\/[\w\-/:*()]{0,200})['"`]/g)) {
        if (lit[1] === '/') continue;
        const re = matcherPattern(`${lit[1]!.replace(/\/$/, '')}(.*)`);
        if (re) out.push(re);
      }
    }
    // `pathname.includes('/admin')`, `/^\/admin/.test(pathname)`.
    for (const m of src.matchAll(/\b(?:pathname|path|url\.pathname|nextUrl\.pathname)\.includes\(\s*['"`](\/[\w\-/]*)['"`]\s*\)/g)) {
      const re = matcherPattern(`${m[1]!.replace(/\/$/, '')}(.*)`);
      if (re) out.push(re);
    }
    for (const m of src.matchAll(/\/\^\\\/([\w-]+)[^/\n]{0,30}\/[gimsuy]*\s*\.test\(\s*(?:pathname|path|url\.pathname|nextUrl\.pathname)\s*\)/g)) {
      const re = matcherPattern(`/${m[1]!}(.*)`);
      if (re) out.push(re);
    }
    for (const m of src.matchAll(/\b(?:pathname|path|url\.pathname|nextUrl\.pathname)\.startsWith\(\s*['"`](\/[\w\-/]*)['"`]\s*\)/g)) {
      const re = matcherPattern(`${m[1]!.replace(/\/$/, '')}(.*)`);
      if (re) out.push(re);
    }
    const cfg = /\bmatcher\s*:\s*\[([^\]]{0,1000})\]/.exec(src);
    if (cfg) {
      for (const lit of cfg[1]!.matchAll(/['"`](\/[\w\-/:*()]{1,200})['"`]/g)) {
        // a catch-all matcher says nothing about which paths are protected
        if (/^\/\(\?|^\/\(\.\*\)$/.test(lit[1]!)) continue;
        const re = matcherPattern(lit[1]!);
        if (re) out.push(re);
      }
    }
  }
  return out;
}

/** The project has some authentication model: a login / session / token library or scheme. */
const AUTH_MODEL_RE =
  /\bOAuth2PasswordBearer\b|\bHTTPBearer\b|\bpassport\b|\bnext-auth\b|\bNextAuth\b|@clerk\/|@auth\/|\bsupabase\.auth\b|\bsignInWith\w+\b|\bflask_login\b|\bLoginManager\b|\bdjango\.contrib\.auth\b|\bexpress-session\b|\bjsonwebtoken\b|\bjwt\.(?:sign|decode)\b|\bbcrypt\w*\b|\bfirebase\/auth\b|\bonAuthStateChanged\b|\bBetter ?Auth\b|\blucia\b/i;

/** Admin pages that are public by nature: sign-in, error and "not allowed" screens. */
const PUBLIC_ADMIN_PAGE_RE = /(?:^|\/)(?:log-?in|sign-?in|sign-?up|register|error|unauthori[sz]ed|forbidden|access-?denied|not-?found|forgot[-_]?password|reset[-_]?password)(?:$|[/_.-])/i;

/** The handler writes or deletes data, charges money, runs a command, or reads a particular user's records. */
const SENSITIVE_OP_RE = new RegExp(
  [
    '\\.(?:insert|insertOne|insertMany|update|updateOne|updateMany|upsert|delete|deleteOne|deleteMany|destroy|remove|create|createMany|save|bulkCreate|bulkWrite|findOneAndUpdate|findOneAndDelete|findByIdAndUpdate|findByIdAndDelete|execute|executemany|commit|add_all|merge)\\s*\\(',
    '\\b(?:INSERT\\s+INTO|DELETE\\s+FROM|UPDATE\\s+[\\w."`]+\\s+SET|DROP\\s+TABLE|TRUNCATE)\\b',
    '\\b(?:prisma|db|supabase|knex|sequelize|mongoose|pool|conn|connection|cursor|session)\\b\\s*[.(]',
    '\\b(?:stripe|paypal|checkout|payment|refund|charge|payout|invoice)\\w*\\b',
    '\\b(?:unlink|rmSync|writeFile\\w*|rmtree|os\\.remove|subprocess|child_process|exec(?:Sync)?|spawn|send(?:Mail|Email)|sendgrid|nodemailer)\\b',
    '(?:\\.\\w*(?:delete|remove|destroy|update|create|insert|save|grant|revoke|ban|approve|reject)\\w*|\\b(?:delete|remove|destroy|drop)[_A-Z]\\w*)\\s*\\(',
    '\\b(?:user_?id|userId|current_?user|req\\.user|request\\.user|session\\.user)\\b',
    '\\b(?:service_?role|SERVICE_ROLE|createAdminClient|supabaseAdmin|adminClient)\\b',
  ].join('|'),
  'i',
);

/** A call that writes, sends, charges or records something (including helpers imported from elsewhere). */
const WRITEISH_CALL_RE = /(?<![\w.])(?:[\w.]+\.)?(?:create|add|insert|update|upsert|delete|remove|destroy|save|store|set|send|submit|register|upload|write|post|book|order|pay|charge|publish|enqueue|queue|log|track|record|import|sync|invite|notify|email|subscribe|signup|login|auth)\w*\s*\(/i;

/** A POST that only computes an answer from its body (no write, no database, no outbound call, no user data) and returns it. */
function handlerIsReadOnlyCompute(r: Route, source: string | undefined): boolean {
  if (!source) return false;
  if (!/(?:^|\/)route\.[jt]sx?$/.test(r.file) && !/(?:^|\/)pages\/api\//.test(r.file)) return false;
  if (handlerIsSensitive(r, source)) return false;
  const text = source.replace(/\b(?:NextResponse|Response)\.json\s*\(/g, 'respond(').replace(/\b(?:req|request)\.json\s*\(/g, 'body(').replace(/\bfunction\s+\w+/g, 'function h').replace(/\b(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?\(/g, 'const h = (');
  return !WRITEISH_CALL_RE.test(text) && !/\bfetch\s*\(|\baxios\b|\bprocess\.env\b|\bcookies\s*\(|\bheaders\s*\(/.test(text);
}

function handlerIsSensitive(r: Route, source: string | undefined): boolean {
  if (!source) return false;
  const text = !r.line || /(?:^|\/)route\.[jt]sx?$/.test(r.file) || /(?:^|\/)pages\/api\//.test(r.file) ? source : handlerSource(r, source);
  return SENSITIVE_OP_RE.test(text);
}

const SERVER_FRAMEWORK_RE = /\b(?:require\(\s*['"]|from\s+['"])(?:express|fastify|koa|@koa\/router|koa-router|hono|@hono\/[\w-]+|@nestjs\/\w+|restify|hapi|@hapi\/hapi|polka|h3|elysia|next\/server|http)['"]|\bRouter\s*\(|\bcreateServer\s*\(|\bnew\s+(?:Hono|Elysia)\b/;
const HTTP_CLIENT_RE = /\b(?:require\(\s*['"]|from\s+['"])(?:axios|ky|got|node-fetch|ofetch|superagent|undici)['"]|\baxios\.create\s*\(|\bfetch\s*\(/;

/** A JS/TS file that calls other servers (axios / fetch wrapper, service client) and defines no server of its own: its `api.post('/x')` calls are not route definitions. */
function isHttpClientFile(file: string, src: string | undefined): boolean {
  // A React component / hook (`'use client'`, or a .tsx / .jsx file that is not a Next route or page) defines no server routes: `Request.Post('/x', cb)` there is a client helper.
  if (src && /\.[jt]sx$/.test(file) && !/(?:^|\/)(?:route|page)\.[jt]sx$/.test(file) && !/(?:^|\/)pages\/api\//.test(file) && !SERVER_FRAMEWORK_RE.test(src)) return true;
  if (src && /^\s*(?:\/\/[^\n]*\n\s*|\/\*[\s\S]*?\*\/\s*)*['"]use client['"]/.test(src) && !/(?:^|\/)route\.[jt]sx?$/.test(file) && !SERVER_FRAMEWORK_RE.test(src)) return true;
  if (!src || !/\.[cm]?[jt]sx?$/.test(file) || /(?:^|\/)(?:route|page)\.[jt]sx?$/.test(file) || /(?:^|\/)pages\/api\//.test(file)) return false;
  return HTTP_CLIENT_RE.test(src) && !SERVER_FRAMEWORK_RE.test(src);
}

/** `cookies().get('session')`, `request.cookies.get('account_token')`, `req.cookies.session`: a cookie whose name says it identifies the caller. */
const SESSION_COOKIE_RE = /\bcookies\s*(?:\(\s*\))?\s*\??\.\s*get\s*\(\s*(?:(['"`])[^'"`]*(?:session|auth|account|user|token|sid|jwt|login)[^'"`]*\1|[A-Za-z_$][\w$.]*(?:SESSION|AUTH|ACCOUNT|USER|TOKEN|COOKIE|session|cookie)\w*)|\b(?:req|request)\.cookies\.(?:session|auth|account|user|token|sid|jwt)\w*\b/i;
/** What the handler does when that cookie is missing: 401 / 403, a redirect, notFound, or an early return on the empty value. */
const COOKIE_ABSENT_RE = /\bstatus\s*:\s*40[13]\b|\b40[13]\b|unauthori[sz]ed|forbidden|\bredirect\s*\(|NextResponse\.redirect|\bif\s*\(\s*!\s*[\w$.?]+\s*\)\s*(?:\{\s*)?(?:return|throw)\b/i;

const LOGOUT_PATH_RE = /(?:^|\/)(?:log-?out|sign-?out)(?:$|[/_.-])/i;

/** Headers a client can set freely that handlers sometimes treat as "who is calling". */
const IDENTITY_HEADER_NAMES = 'x-user-id|x-userid|x-user|x-uid|x-account-id|x-accountid';
const IDENTITY_HEADER_LIT_RE = new RegExp(`['"\`](${IDENTITY_HEADER_NAMES})['"\`]`, 'i');
const HEADER_WORD_RE = /\bheaders?\b/i;
/** A trusted proxy / middleware writes the header itself after verifying the caller (`requestHeaders.set('x-user-id', claims.sub)`). */
const IDENTITY_HEADER_SET_RE = new RegExp(`(?:\\.\\s*(?:set|append)\\s*\\(|\\bsetHeader\\s*\\()\\s*['"\`](?:${IDENTITY_HEADER_NAMES})['"\`]`, 'i');

/** Project-wide: some server-side module (middleware, API code) sets the identity header itself, so reading it downstream can be sound. */
function serverSetsIdentityHeader(sources: Map<string, string>): boolean {
  for (const [file, src] of sources) {
    if (/\.[jt]sx$/.test(file) && !MIDDLEWARE_FILE_RE.test(file)) continue;
    if (IDENTITY_HEADER_SET_RE.test(src)) return true;
  }
  return false;
}

/** Names of functions (in any file) whose body reads an identity header: a handler that calls one takes its identity from the header. */
function identityHeaderHelpers(sources: Map<string, string>): Set<string> {
  const out = new Set<string>();
  for (const src of sources.values()) {
    if (!IDENTITY_HEADER_LIT_RE.test(src)) continue;
    const re = new RegExp(IDENTITY_HEADER_LIT_RE.source, 'gi');
    let m: RegExpExecArray | null;
    while ((m = re.exec(src)) !== null) {
      const before = src.slice(Math.max(0, m.index - 600), m.index);
      const decls = [...before.matchAll(/(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>))/g)];
      const last = decls[decls.length - 1];
      const name = last?.[1] ?? last?.[2];
      // an exported helper (not a route handler method) that reads the header
      if (name && !/^(?:GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|handler)$/.test(name)) out.add(name);
    }
  }
  return out;
}

/** The identity header this handler takes as the caller, or null: read in the handler's own file, or through a helper that reads it. */
function identityHeaderRead(htext: string, helpers: Set<string>): string | null {
  const lit = IDENTITY_HEADER_LIT_RE.exec(htext);
  if (lit && HEADER_WORD_RE.test(htext)) return lit[1]!.toLowerCase();
  for (const h of helpers) {
    if (new RegExp(`(?<![\\w$.])${h.replace(/\$/g, '\\$')}\\s*\\(`).test(htext)) return 'x-user-id';
  }
  return null;
}

export function unauthenticatedRoutes(routes: Route[], sources: Map<string, string>, opts: RouteAuthOptions = {}): UnauthRoute[] {
  // Route-table routes (Django URLconf, Flask add_url_rule, …) point at a handler elsewhere: auth is not judged from them.
  // tRPC procedures (0.8.2) feed policy drafting and the active test; their guard is a name heuristic, so no static missing-auth finding.
  const code = routes.filter((r) => r.source !== 'openapi' && r.source !== 'table' && r.source !== 'trpc');
  const projectUsesAuth = code.some((r) => r.guarded) || [...sources.values()].some((s) => GUARD_RE.test(s) || AUTH_MODEL_RE.test(s));
  // Guard lookups below ignore middleware that provably never rejects; "has auth at all" above reads the original text.
  sources = neutralisePassThrough(sources);
  const aliases = authAliases(sources);
  const middleware = [...nextMiddlewareGuards(sources), ...plainMiddlewareGuards(sources)];
  const publicOnly = nextMiddlewarePublicOnly(sources);
  const honoAuth = honoAppUsesAuth(sources);
  const out: UnauthRoute[] = [];
  const seen = new Set<string>();
  const mountMemo = new Map<string, boolean>();
  const headerSetServerSide = serverSetsIdentityHeader(sources);
  const headerHelpers = headerSetServerSide ? new Set<string>() : identityHeaderHelpers(sources);

  for (const r of code) {
    if (r.guarded) continue;
    if (isHttpClientFile(r.file, sources.get(r.file))) continue;
    // A Next route file whose code (comments removed) exports nothing has no handler: there is no endpoint to protect.
    if (/(?:^|\/)route\.[jt]sx?$/.test(r.file) && sources.has(r.file) && !/\bexport\b|module\.exports|\bapp\.(?:get|post|put|patch|delete|all)\b/.test(sources.get(r.file)!.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, ''))) continue;
    const method = r.method.toUpperCase();
    const admin = ADMIN_PATH_RE.test(r.path);
    // The caller's identity comes from a header the client sets (`x-user-id`) and no real check sits in the handler: anyone can act as anyone. Any method.
    {
      const hSrc = sources.get(r.file);
      const hText = hSrc ? handlerText(r, hSrc) : '';
      const hdr = !headerSetServerSide && hText && /\.[cm]?[jt]sx?$|\.py$/.test(r.file) ? identityHeaderRead(hText, headerHelpers) : null;
      if (hdr && hSrc && !handlerHasGuard(r, hSrc, aliases) && handlerIsSensitive(r, hSrc) && !isGoneStub(hText)) {
        const hkey = `${method} ${r.path} ${r.file}`;
        if (!seen.has(hkey)) {
          seen.add(hkey);
          out.push({ route: r, severity: 'critical', reason: admin ? 'admin' : method === 'DELETE' ? 'delete' : 'mutating', identityHeader: hdr });
        }
        continue;
      }
    }
    // Flask's bare @app.route is GET-only, but the parser reports it as ALL; Express app.all is real.
    const mutating = MUTATING.has(method) || (method === 'ALL' && !/\.py$/i.test(r.file));
    if (!admin && !mutating) continue;
    const fileBasedRoute = /(?:^|\/)route\.[jt]sx?$/.test(r.file) || /(?:^|\/)pages\/api\//.test(r.file);
    const destructive = !opts.noAuthLocalApp && fileBasedRoute && !!sources.get(r.file) && destructiveAdminWrite(sources.get(r.file)!) !== null;
    // Credits / balance / plan changed for an id the request supplies, nobody checked: the same proof for any server route (not only service-role clients).
    const privWrite = !opts.noAuthLocalApp && /\.[cm]?[jt]sx?$/.test(r.file) && !!sources.get(r.file) && privilegedColumnWrite(handlerText(r, sources.get(r.file)!)) !== null;
    if (!admin && method !== 'DELETE' && !destructive && !privWrite && (!projectUsesAuth || PUBLIC_POST_RE.test(r.path) || (PUBLIC_RECOVERY_RE.test(r.path) && !ACCOUNT_PARAM_BEFORE_RE.test(r.path)))) continue;
    if (handlerHasGuard(r, sources.get(r.file), aliases)) continue;
    // A retired endpoint: the handler only answers 410 / 404 / 501 ("gone", "not implemented"), nothing runs.
    if (sources.get(r.file) && isGoneStub(handlerText(r, sources.get(r.file)!))) continue;
    // Guards the route graph cannot see: a mount behind an auth middleware in another file, a `before_request` hook,
    // an early `if (!session) return`, or a helper that throws / redirects when nobody is signed in.
    const fileSrc = sources.get(r.file);
    if (fileSrc) {
      const fileBased = /(?:^|\/)(?:route|page)\.[jt]sx?$/.test(r.file) || /(?:^|\/)pages\/api\//.test(r.file);
      if (!fileBased && /\.[cm]?[jt]sx?$/.test(r.file)) {
        let mg = mountMemo.get(r.file);
        if (mg === undefined) mountMemo.set(r.file, (mg = mountGuarded(r.file, sources)));
        if (mg) continue;
      }
      if (/\.py$/i.test(r.file) && hasBeforeRequestGuard(fileSrc)) continue;
      if (/\.[cm]?[jt]sx?$/.test(r.file) && r.line && hasEarlierGuardUse(fileSrc, r.line)) continue;
    }
    const htext = fileSrc ? handlerText(r, fileSrc) : '';
    if (htext && IDENTITY_SOURCE_RE.test(htext) && EARLY_EXIT_RE.test(htext)) continue;
    // The handler reads the session / account cookie itself, looks it up and turns signed-out callers away (or answers with no account): its own check, in a shape we do not model.
    const readsSessionCookie = !!htext && SESSION_COOKIE_RE.test(htext) && COOKIE_ABSENT_RE.test(htext);
    const helper = htext ? helperGuardKind(htext, r.file, sources) : null;
    if (helper === 'guard') continue;
    // An imported helper with an auth / admin / session / guard-like name called before the handler's first data operation
    // (`requireAdmin()`, `assertAdmin(req)`, `withAdmin(handler)`): its body is out of reach, but it is the caller check in all likelihood.
    const gateByName = !!fileSrc && !!htext && (/(?:^|\/)route\.[jt]sx?$/.test(r.file) || /(?:^|\/)pages\/api\//.test(r.file)) && callsImportedGate(blankStrings(htext), fileSrc);
    const unresolvedGuard = helper === 'weak' || gateByName;
    // Sign-in / error / not-allowed screens under /admin are public on purpose.
    if (admin && method === 'GET' && PUBLIC_ADMIN_PAGE_RE.test(r.path)) continue;
    if (middleware.some((re) => re.test(r.path))) continue;
    if (readsSessionCookie && !admin) {
      out.push({ route: r, severity: 'info', reason: method === 'DELETE' ? 'delete' : 'mutating', cookieSession: true });
      continue;
    }
    if (coveredByAuthLayout(r.file, sources)) continue;
    // A catch-all that only hands every request to a Hono app: the app's own routes carry the auth middleware.
    if (honoAuth && isHonoMount(sources.get(r.file))) continue;
    // Middleware requires sign-in for every non-public path: only an admin path can still be missing its role check.
    const signedIn = publicOnly !== null && /^\//.test(r.path) && !publicOnly.some((re) => re.test(r.path)) && /(?:^|\/)(?:src\/)?(?:app|pages)\//.test(r.file);
    if (signedIn && !admin) continue;

    const key = `${method} ${r.path} ${r.file}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (LOGOUT_PATH_RE.test(r.path) && (method === 'GET' || method === 'POST')) {
      out.push({ route: r, severity: 'info', reason: admin ? 'admin' : 'mutating', logout: true });
      continue;
    }
    const reason = admin ? 'admin' : method === 'DELETE' ? 'delete' : 'mutating';
    // A service-role / admin client changes rows picked by a request id and nothing checks the caller: the database cannot refuse it either.
    if ((destructive || privWrite) && !signedIn) {
      out.push({ route: r, severity: 'critical', reason, destructiveAdmin: true, ...(privWrite && !destructive ? { privilegedWrite: true } : {}) });
      continue;
    }
    // Only touches tables whose RLS policies are all admin-only: a non-admin caller gets no rows / no writes from the database.
    const admins = opts.adminOnlyTables;
    if (admins && admins.size > 0 && /(?:^|\/)route\.[jt]sx?$/.test(r.file)) {
      const tables = tablesOf(sources.get(r.file) ?? '', sources);
      const cmd = ({ GET: 'select', POST: 'insert', PUT: 'update', PATCH: 'update', DELETE: 'delete' } as Record<string, string>)[method];
      if (tables && cmd && tables.every((t) => admins.get(t)?.has(cmd))) {
        out.push({ route: r, severity: 'warning', reason, rlsBacked: tables });
        continue;
      }
    }
    if (signedIn) out.push({ route: r, severity: 'warning', reason, signedInOnly: true });
    else if (opts.noAuthLocalApp && !projectUsesAuth) out.push({ route: r, severity: 'warning', reason, noAuthApp: true });
    else {
      // Critical needs proof: the handler touches sensitive data or actions, with no guard anywhere we can see, in an app
      // that does have an authentication model elsewhere. "No guard found" alone is a warning.
      // No auth model anywhere still counts for a public web service; the local / desktop tool case was capped above.
      // Owner rule: critical only when the project has no authentication model anywhere, is not a local / desktop tool, and the handler does a sensitive operation.
      // When an auth model exists elsewhere, a route with no guard we can see is a warning (a wrapper, decorator, middleware or layout may guard it).
      const proven = reason !== 'mutating' && !projectUsesAuth && !opts.noAuthLocalApp && handlerIsSensitive(r, sources.get(r.file));
      const sev = unresolvedGuard || (reason === 'mutating' && handlerIsReadOnlyCompute(r, sources.get(r.file))) ? 'info' : proven ? 'critical' : 'warning';
      out.push({ route: r, severity: sev, reason, ...(unresolvedGuard ? { unresolvedGuard: true } : {}), ...(sev === 'warning' ? { guardUnseen: true } : {}) });
    }
  }
  return out;
}
