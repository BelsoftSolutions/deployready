/**
 * Auth-guard detection and severity for Supabase Edge Functions (shared by the file-level check in edgeFn.ts and the
 * config.toml check in supabase/edgeFunctions.ts, so both report the same severity for the same function).
 *
 * The public anon key ships in every web bundle and satisfies `verify_jwt = true`, so a function is "callable by anyone" unless its
 * code checks the caller: a user (auth.getUser / getSession / JWT verify), a signature, a shared secret (cron header compared with
 * a server-only env value) or a looked-up capability token (format check + DB lookup + expiry / revocation).
 */
import { comparesSecretEnv } from './secretCompare';
import { parseCached, unwrap, walk, type N } from '../web/taint';
import { privilegedColumnWrite } from './routeDestructive';

export const SERVICE_RE = /SERVICE_ROLE|serviceRole|service_role|SUPABASE_SERVICE_KEY|SUPABASE_SECRET_KEY|\bsb_secret_|supabaseAdmin\b|createAdminClient/;
export const AUTH_CHECK_RE =
  /\.auth\.getUser\s*\(|\.auth\.getClaims\s*\(|\bgetUser\s*\(\s*(?:token|jwt)|\bjwtVerify\s*\(|\bjwt\.verify\s*\(|\bverify\s*\(\s*(?:token|jwt)|constructEvent(?:Async)?\s*\(|\bwebhooks?\.|timingSafeEqual|svix|\bverifySignature|crypto\.subtle\.(?:verify|sign)|\bhmac\b|createHmac|x-signature|stripe-signature|x-hub-signature|x-supabase-signature|x-shopify-hmac|\bgetSession\s*\(|auth\.admin\.getUserById|verifyAuth|requireAuth|authenticate\w*\s*\(|checkAuth|assertUser|getAuthUser|requireUser|\brequire(?:Admin|Moderator|Staff|Auth|User|Role|Mobile|Service|Session|Client|Caller|Org)\w*\s*\(|(?:Admin|Auth|Role|Permission)Guard|\bverif(?:y|icar)\w*(?:token|jwt|auth)\w*\s*\(|\b(?:protect|authorize|authorise)\w*\s*\(|isAuthenticated|ensureLoggedIn|withAuth|checkPermission|assertAdmin/i;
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
const SIGNATURE_RE = /constructEvent(?:Async)?\s*\(|\bverifyWebhook\w*\s*\(|\.webhooks\.(?:verify|unwrap)\w*\s*\(|\bcreate\w*Webhook\w*Handler\s*\(|\bwebhook\w*\.verify\s*\(|\bwh\.verify\s*\(|\bnew\s+Webhook\s*\(|\bverifySignature|crypto\.subtle\.(?:verify|sign)|\bcreateHmac\b|\btimingSafeEqual\b|\bsvix\b|stripe-signature|x-hub-signature|x-signature|x-shopify-hmac|x-slack-signature|x-twilio-signature/i;

/** A share / invite / reset token that is validated, looked up and checked for expiry or revocation. */
export function isTokenGated(source: string): boolean {
  if (!TOKEN_INPUT_RE.test(source) || !TOKEN_LOOKUP_RE.test(source)) return false;
  if (!(TOKEN_EXPIRY_RE.test(source) || TOKEN_REVOKED_RE.test(source))) return false;
  // the token must come from the request (body, query string or a path segment), not a constant
  if (!/\breq(?:uest)?\.(?:json|formData|text|url)\b|searchParams\.get\s*\(|\bawait\s+(?:req|request)\.json\s*\(|\bnew\s+URL\s*\(\s*req/.test(source)) return false;
  return TOKEN_FORMAT_RE.test(source) || (TOKEN_EXPIRY_RE.test(source) && TOKEN_REVOKED_RE.test(source));
}

/** A named verifier / validator helper for a signature, shared secret, internal token or caller (`verifyHmac(...)`, `validateInternalToken(req, secret)`). */
const VERIFIER_CALL_RE = /\b(?:verify|validate|check|assert|authenticate|authorize)\w*(?:hmac|signature|sig|secret|token|key|caller|internal|service)\w*\s*\(|\b\w*(?:constantTime|timingSafe|safe)(?:Equal|Compare)\w*\s*\(/i;
const SECRET_HEADER_RE = /headers\.get\(\s*['"`](x-[\w-]*(?:secret|key|token|signature|auth|sig)[\w-]*)['"`]\s*\)/gi;
const REJECT_RE = /\b40[123]\b|unauthori[sz]ed|forbidden/i;

/**
 * A custom auth header (`x-<app>-secret`, `x-ingest-key`, `x-cron-token`) that is read and compared (`!==`, a constant-time compare, a verifier
 * helper) before the function does anything, with a 401 / 403 on mismatch. The secret may come from the environment, a vault or a
 * helper, so the compare target is not required to be a literal `Deno.env.get`.
 */
export function comparesSecretHeader(source: string): boolean {
  if (!REJECT_RE.test(source)) return false;
  for (const m of source.matchAll(SECRET_HEADER_RE)) {
    const after = source.slice(m.index!, m.index! + 400);
    const before = source.slice(Math.max(0, m.index! - 120), m.index!);
    const inline = /^[^;\n]{0,80}?(?:[!=]==?|\bincludes\s*\(|\b(?:equal|compare|verify|validate|check|safe)\w*\s*\()/i.test(m[0] + after.slice(m[0].length));
    const v = /(?:(?:const|let|var)\s+|,\s*)(\w+)\s*(?::[^=\n]+)?=\s*(?:\(?\s*)?(?:await\s+)?(?:\w+\.)*$/.exec(before);
    const name = v?.[1];
    const viaVar = !!name && new RegExp(`[!=]==?\\s*${name}\\b|\\b${name}\\s*[!=]==?|\\b(?:\\w*(?:equal|compare|match|verify|validate|check|safe)\\w*)\\s*\\([^)]*\\b${name}\\b`, 'i').test(source);
    if (inline || viaVar) return true;
  }
  return false;
}

const GUARD_HELPER_NAME_RE = /^(?:(?:require|assert|ensure|guard|exigir|verify|authori[sz]e|authenticate)(?:[A-Z_]\w*)?|\w*[_]guard|\w*Guard|is\w*Caller|get\w*Caller|getCaller|is\w*Authori[sz]ed\w*|\w*(?:Cron|Job|Internal|Scheduler)Call(?:er)?|check\w*Auth\w*|validate\w*Request\w*|isCron\w*|has(?:Valid|Correct)\w*(?:Secret|Token|Key)\w*|isValid\w*(?:Secret|Token|Key)\w*)$/;
const NOT_GUARD_NAME_RE = /rate|limit|quota|throttle|env|body|input|schema|param|valid(?:ate)?input|field|config|payload|json|string|number/i;
const LOCAL_IMPORT_RE = /import\s+(?:type\s+)?(?:([A-Za-z_$][\w$]*)\s*,?\s*)?(?:\{([^}]*)\})?\s*from\s*['"`](\.{1,2}\/[^'"`]*)['"`]/g;

/**
 * An auth helper imported from a local module (`import { requireStaff, isInternalCaller } from '../_shared/auth.ts'`) and actually called.
 * Its body is in another file, but the name says it checks the caller (`require*`, `assert*`, `ensure*`, `guard*`, `exigir*`, `verify*`, `*_guard`, `is*Caller`, `get*Caller`).
 */
export function callsImportedGuard(source: string): boolean {
  const called = (n: string): boolean => new RegExp(`(?<![\\w$.])${n.replace(/\$/g, '\\$')}\\s*\\(`).test(source);
  for (const m of source.matchAll(LOCAL_IMPORT_RE)) {
    const names: string[] = [];
    if (m[1]) names.push(m[1]);
    for (const part of (m[2] ?? '').split(',')) {
      const n = part.trim().split(/\s+as\s+/).pop()!.trim();
      if (/^[A-Za-z_$][\w$]*$/.test(n)) names.push(n);
    }
    for (const n of names) {
      if (!GUARD_HELPER_NAME_RE.test(n) || NOT_GUARD_NAME_RE.test(n)) continue;
      if (called(n)) return true;
    }
  }
  // A guard helper defined in the same file (`function isAuthorizedCronCall(req) {...}`) and called.
  for (const m of source.matchAll(/(?:\bfunction\s+([A-Za-z_$][\w$]*)\s*\(|\b(?:const|let)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>))/g)) {
    const n = m[1] ?? m[2]!;
    if (!GUARD_HELPER_NAME_RE.test(n) || NOT_GUARD_NAME_RE.test(n) || !/^(?:is|has|check|validate|verify|require|assert|ensure|authori[sz]e|authenticate)/i.test(n)) continue;
    if ([...source.matchAll(new RegExp(`(?<![\\w$.])${n.replace(/\$/g, '\\$')}\\s*\\(`, 'g'))].length >= 2) return true; // definition + at least one call
  }
  return false;
}


const AUTH_WORDS = new Set(['auth', 'authenticate', 'authenticated', 'authorize', 'authorise', 'authorized', 'guard', 'verify', 'admin', 'caller', 'session', 'require', 'permission', 'permissions', 'role', 'roles', 'device', 'token', 'member', 'staff', 'owner', 'tenant']);
/** Whole words of an identifier (`requireStaff` -> require, staff; `get_user_role` -> get, user, role): `controller`, `renderDocTemplate`, `remember` hold no auth word. */
export function nameHasAuthWord(name: string): boolean {
  return name.split(/[_$]+|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])/).some((w) => AUTH_WORDS.has(w.toLowerCase()));
}

/** The header read at `at` (matched text `text`) is compared where it is read, or through the variable it is stored in. */
function headerValueCompared(source: string, at: number, text: string): boolean {
  const after = source.slice(at + text.length, at + text.length + 200);
  if (/^\s*(?:\)\s*)?(?:[!=]==?|\.includes\s*\()/.test(after) || /^[^;\n]{0,60}?(?:timingSafeEqual|safeEqual|compare\w*)\s*\(/i.test(after)) return true;
  const before = source.slice(Math.max(0, at - 120), at);
  const name = /(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:\(?\s*)?(?:await\s+)?(?:\w+\.)*$/.exec(before)?.[1];
  if (/(?:[!=]==?|timingSafeEqual\s*\(|safeEqual\s*\(|\bcompare\w*\s*\()\s*$/.test(before)) return true;
  return !!name && new RegExp(`[!=]==?\\s*${name}\\b|\\b${name}\\s*[!=]==?|\\b(?:\\w*(?:equal|compare|verify|validate|check|safe)\\w*)\\s*\\([^)]*\\b${name}\\b`, 'i').test(source);
}
const AUTH_LIKE_RE = new RegExp(
  [
    '\\.auth\\.\\w+\\s*\\(', // supabase.auth.getUser / getClaims / admin.*
    '\\bgetUser\\s*\\(', '\\bjwtVerify\\s*\\(', '\\bjwt\\.verify\\s*\\(', '\\bverify\\s*\\(',
    // the caller's Authorization header forwarded to a client (the database still applies the caller's policies)
    'global\\s*:\\s*\\{\\s*headers\\s*:\\s*\\{[^}]*Authorization',
    // a wrapper / handler factory with an auth option, or an auth wrapper around the handler
    '\\bauth\\s*:\\s*(?!false\\b)(?!\\{\\s*(?:persistSession|autoRefreshToken|detectSessionInUrl|storage|flowType|storageKey|debug)\\b)[\\w\'"`{\\[]', '\\b(?:serve|Deno\\.serve|createHandler|withSupabase)\\s*\\(\\s*(?:\\{[^)]*?\\bauth\\b|with\\w*(?:Auth|Guard|User|Session|Role|Admin)\\w*\\s*\\()',
    '\\bwith(?:Auth|Guard|User|Session|Role|Admin|Permission)\\w*\\s*\\(', '\\b(?:authenticated|authed|protected)\\w*\\s*\\(',
    // a comparison of a header or bearer value with the service key
    '(?:authorization|authHeader|bearer|token)\\w*[^;\\n]{0,80}(?:includes|===|!==|==|!=|startsWith|endsWith)\\s*\\(?[^;\\n]{0,80}(?:SERVICE_ROLE|SERVICE_KEY|serviceRole|serviceKey|service_role|service_key)',
    '(?:SERVICE_ROLE|SERVICE_KEY|serviceRole|serviceKey|service_role|service_key)\\w*[^;\\n]{0,80}(?:===|!==|==|!=|includes)\\s*\\(?[^;\\n]{0,80}(?:authorization|authHeader|bearer|token)',
    '`Bearer \\$\\{[^}]*(?:service|SERVICE)[^}]*\\}`',
    '(?:includes|===|!==|==|!=)\\s*\\(?\\s*(?:Deno\\.env\\.get\\s*\\(\\s*[\'"`][^\'"`]*SERVICE|\\w*service\\w*key)',
  ].join('|'),
  'i',
);
const AUTH_HEADER_USED_RE = /headers\.get\(\s*['"`]authorization['"`]\s*\)/i;

/**
 * Any construct in the handler that looks like it checks or forwards the caller's identity, whether or not its shape is recognised as sufficient:
 * an auth call, a forwarded Authorization header, an x-*secret / key / token header, a local helper named auth / guard / verify / admin / caller /
 * session / require / permission / role, a wrapper with an auth option, or a comparison with the service key. Used to keep the verdict below
 * critical ("unknown auth shape cannot be critical"). A header that is only tested for presence (authHeaderPresenceOnly) is not a construct.
 */
export function hasAuthLikeConstruct(source: string): boolean {
  // `admin.auth.admin.createUser(...)` is the service-role API doing work, not a check of who is calling.
  source = source.replace(/\.auth\.admin\.(?!getUserById\b)\w+\s*\(/g, '.ADMIN_CALL(');
  if (AUTH_LIKE_RE.test(source)) return true;
  // A secret-like header only counts when its value is compared (inline or through the variable it was read into); merely reading it is not a check.
  for (const m of source.matchAll(SECRET_HEADER_RE)) if (headerValueCompared(source, m.index!, m[0])) return true;
  SECRET_HEADER_RE.lastIndex = 0;
  if (AUTH_HEADER_USED_RE.test(source) && !authHeaderPresenceOnly(source)) return true;
  for (const m of source.matchAll(LOCAL_IMPORT_RE)) {
    const names: string[] = [];
    if (m[1]) names.push(m[1]);
    for (const part of (m[2] ?? '').split(',')) {
      const n = part.trim().split(/\s+as\s+/).pop()!.trim();
      if (/^[A-Za-z_$][\w$]*$/.test(n)) names.push(n);
    }
    for (const n of names) {
      if (nameHasAuthWord(n) && !NOT_GUARD_NAME_RE.test(n) && new RegExp(`(?<![\\w$.])${n.replace(/\$/g, '\\$')}\\s*\\(`).test(source)) return true;
    }
  }
  return false;
}

const DISABLED_RE = /\b(?:410|501|503)\b|disabled|deprecated|\bgone\b|removed|not implemented|retired|no longer|temporarily unavailable/i;
const isFnNode = (n: N): boolean => !!n && (n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression');

/**
 * The entry handler returns a "disabled / gone / not implemented" response unconditionally before any logic (`return new Response('disabled', { status: 410 })`
 * at the top level of the handler body, or an expression-bodied handler that only builds such a response). The code after it is dead.
 */
export function handlerDisabled(source: string, key = 'edge-handler'): boolean {
  if (!DISABLED_RE.test(source)) return false;
  const ast = parseCached(key, source);
  if (!ast) return false;
  const fns = new Map<string, N>();
  const handlers: N[] = [];
  walk(ast.program, (n) => {
    if (n.type === 'FunctionDeclaration' && n.id) fns.set(n.id.name, n);
    if (n.type === 'VariableDeclarator' && n.id?.type === 'Identifier' && n.init && isFnNode(unwrap(n.init))) fns.set(n.id.name, unwrap(n.init));
    if (n.type === 'CallExpression') {
      const c = unwrap(n.callee);
      const nm = c.type === 'Identifier' ? c.name : c.type === 'MemberExpression' && !c.computed && c.property.type === 'Identifier' ? `${c.object?.name ?? ''}.${c.property.name}` : '';
      if (nm === 'serve' || nm === 'Deno.serve' || nm === 'Bun.serve') {
        const a = n.arguments.map(unwrap).filter((x: N) => isFnNode(x) || x.type === 'Identifier');
        if (a.length) handlers.push(a[a.length - 1]);
      }
    }
    if (n.type === 'ExportDefaultDeclaration') {
      const d = unwrap(n.declaration);
      if (isFnNode(d) || d.type === 'Identifier') handlers.push(d);
    }
  });
  if (handlers.length !== 1) return false;
  let h = handlers[0];
  if (h.type === 'Identifier') h = fns.get(h.name);
  if (!isFnNode(h)) return false;
  const text = (n: N): string => source.slice(n.start, n.end);
  if (h.body.type !== 'BlockStatement') return DISABLED_RE.test(text(h.body)) && /\bResponse\b/.test(text(h.body));
  for (const st of h.body.body) {
    if (st.type === 'ReturnStatement' && st.argument && DISABLED_RE.test(text(st.argument)) && /\bResponse\b|\bjson\b/.test(text(st.argument))) return true;
    if (st.type === 'ReturnStatement' || st.type === 'ThrowStatement') return false;
  }
  return false;
}

/**
 * The Authorization header is read, but only to see that it is there: `if (!authHeader) return 401`, `authHeader?.startsWith('Bearer ')`,
 * `const token = authHeader.replace('Bearer ', '')` followed by `if (!token)`. The value is never verified (no getUser / JWT verification),
 * compared with a secret, or forwarded to a client, so any string passes.
 */
export function authHeaderPresenceOnly(source: string): boolean {
  if (!AUTH_HEADER_RE.test(source)) return false;
  const names = new Set<string>();
  const decl = /\b(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*([^;\n]*)/g;
  const derivedDecls = new Set<number>();
  // names holding the header, then names derived from them (`token = authHeader.replace('Bearer ', '')`)
  for (const m of source.matchAll(decl)) {
    if (!/headers\.get\(\s*['"]authorization['"]\s*\)|headers\s*\[\s*['"]authorization['"]\s*\]/i.test(m[2]!)) continue;
    if (/[!=]==?|\bincludes\s*\(|\bequals?\b|timingSafe/.test(m[2]!.replace(/[!=]==?\s*(?:null|undefined|'')/g, ''))) return false; // compared where it is read
    names.add(m[1]!);
  }
  for (let round = 0; round < 2; round++) {
    for (const m of source.matchAll(decl)) {
      for (const n of [...names]) {
        if (new RegExp(`\\b${n}\\b[^;\\n]*\\.(?:replace|split|slice|substring|substr|match|trim)\\s*\\(|\\b${n}\\b\\s*\\?\\.\\s*(?:replace|split|slice)`).test(m[2]!)) {
          names.add(m[1]!);
          derivedDecls.add(m.index!);
        }
      }
    }
  }
  // Header read inline (never stored): `if (!req.headers.get('Authorization')?.startsWith('Bearer '))`
  const headerRead = /(?:\breq(?:uest)?\.)?headers\.get\(\s*['"]authorization['"]\s*\)|\.headers\s*\[\s*['"]authorization['"]\s*\]/gi;
  for (const m of source.matchAll(headerRead)) {
    const lineStart = source.lastIndexOf('\n', m.index!) + 1;
    const before = source.slice(lineStart, m.index!);
    if (/(?:const|let|var)\s+\w+\s*(?::[^=\n]+)?=\s*[^;]*$/.test(before) && !/\bif\s*\(/.test(before)) continue; // stored: checked through its name below
    const lineEnd = source.indexOf('\n', m.index!);
    const line = source.slice(lineStart, lineEnd < 0 ? undefined : lineEnd);
    const rest = line.replace(m[0], ' ').replace(/\??\.\s*(?:startsWith|includes)\s*\([^)]*\)/g, ' ').replace(/[!=]==?\s*(?:null|undefined|'')/g, ' ');
    if (/\bAuthorization\b|\bgetUser\b|\bverify|\bjwt|\bcreateClient|[!=]==?|\bfetch\b/i.test(rest.replace(/\b(?:if|return)\b/g, ' ')) && !/^\s*(?:\}\s*)?(?:else\s+)?if\s*\(\s*[!(\s]*[\s)]*(?:\|\||&&)?[\s!(]*[\s)]*(?:\{|return\b|throw\b)/.test(rest)) return false;
    if (!/\bif\s*\(|!\s*$|\?\.\s*(?:startsWith|includes)|\b(?:startsWith|includes)\s*\(/.test(line) && !/!\s*$/.test(before)) return false;
  }
  if (names.size === 0) return true;
  for (const n of names) {
    for (const m of source.matchAll(new RegExp(`\\b${n}\\b`, 'g'))) {
      if (/(?:const|let|var)\s+$/.test(source.slice(Math.max(0, m.index! - 8), m.index!))) continue; // its own declaration
      // the statement the use sits in (a `;`, `{` or line break ends it)
      const stmtStart = Math.max(source.lastIndexOf(';', m.index!), source.lastIndexOf('\n', m.index!), source.lastIndexOf('{', m.index!)) + 1;
      const ends = [source.indexOf(';', m.index!), source.indexOf('\n', m.index!)].filter((x) => x >= 0);
      const stmt = source.slice(stmtStart, ends.length ? Math.min(...ends) : undefined);
      let rest = stmt;
      for (const d of derivedDecls) if (d >= stmtStart && d <= stmtStart + stmt.length) rest = '';
      rest = rest
        .replace(new RegExp(`!\\s*${n}\\b`, 'g'), ' ')
        .replace(new RegExp(`\\b${n}\\s*\\??\\.\\s*(?:startsWith|includes)\\s*\\([^)]*\\)`, 'g'), ' ')
        .replace(new RegExp(`\\b${n}\\s*[!=]==?\\s*(?:null|undefined|'')`, 'g'), ' ');
      if (new RegExp(`\\b${n}\\b`).test(rest)) return false;
    }
  }
  return true;
}

/** A cron / webhook / internal secret (by header or env name) that is COMPARED with something in the same statement: reading the env var to call an upstream API does not make the caller authenticated. */
const NAMED_SECRET_RE = /x-webhook-secret|webhook[-_]?secret|cron[-_]?secret|x-cron[-\w]*|INTERNAL_SECRET|INTERNAL_API_KEY|API_SECRET|SERVICE_SECRET/gi;
const COMPARE_RE = /[!=]==?|\btimingSafeEqual\s*\(|\.includes\s*\(|\b(?:safe|constantTime|timingSafe)\w*\s*\(|\b(?:equal|compare|verify|validate|check)\w*\s*\(/i;
export function namedSecretCompared(source: string): boolean {
  NAMED_SECRET_RE.lastIndex = 0;
  for (const m of source.matchAll(NAMED_SECRET_RE)) {
    const from = source.lastIndexOf('\n', m.index!) + 1;
    const end = source.indexOf('\n', m.index! + m[0].length);
    const stmt = source.slice(from, end < 0 ? undefined : end);
    // `const expected = Deno.env.get('CRON_SECRET')` then `if (hdr !== expected)`: the name's variable is compared on a later line.
    const decl = /(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=/.exec(stmt)?.[1];
    if (COMPARE_RE.test(stmt.replace(/^\s*(?:const|let|var)\s+\w+\s*(?::[^=\n]+)?=/, ''))) return true;
    if (decl && new RegExp(`[!=]==?\\s*${decl}\\b|\\b${decl}\\s*[!=]==?|(?:timingSafeEqual|equal|compare|safe\\w*)\\s*\\([^)]*\\b${decl}\\b`, 'i').test(source)) return true;
  }
  return false;
}

/** `x-api-key` header read, hashed, and looked up in a table (`.eq('key_hash', hash)`, `where key_hash = $1`) with a rejection when nothing matches: the key is the caller check. */
const KEY_HASH_LOOKUP_RE = /\.(?:eq|match|filter)\s*\(\s*(?:['"`][\w.]*(?:key|token|secret)_?hash(?:ed)?[\w.]*['"`]|\{[^}]*(?:key|token|secret)_?hash[^}]*\})|\bwhere\s+[\w."]*(?:key|token|secret)_?hash\w*\s*=|\.rpc\s*\(\s*['"`][^'"`]*(?:verify|validate|check|lookup|resolve)[\w]*(?:api_?)?key[^'"`]*['"`]/i;
const API_KEY_HEADER_RE = /headers\.get\(\s*['"`](?:x-[\w-]*(?:api|key|token)[\w-]*|apikey|api-key)['"`]\s*\)|headers\s*\[\s*['"`](?:x-[\w-]*(?:api|key)[\w-]*|apikey)['"`]\s*\]/i;
export function hashedKeyLookup(source: string): boolean {
  return API_KEY_HEADER_RE.test(source) && KEY_HASH_LOOKUP_RE.test(source) && REJECT_RE.test(source);
}

/** Which kinds of caller check a function's code contains. */
export function detectGuards(source: string): Guards {
  const user = USER_RE.test(source) || callsImportedGuard(source);
  const signature = SIGNATURE_RE.test(source) || VERIFIER_CALL_RE.test(source) && /hmac|signature|sig\b/i.test(source);
  const secretCompare = comparesSecretEnv(source) || comparesSecretHeader(source) || hashedKeyLookup(source) || (VERIFIER_CALL_RE.test(source) && REJECT_RE.test(source));
  const capabilityToken = isTokenGated(source);
  const any = user || signature || secretCompare || AUTH_CHECK_RE.test(source) || namedSecretCompared(source) || (AUTH_HEADER_RE.test(source) && !authHeaderPresenceOnly(source));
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
const TOKEN_KEYS = 'access_?token|id_?token|refresh_?token|session_?token|sas_?token|signed_?token|action_?link|hashed_?token|jwt';
/** The response body carries an issued credential: a token key INSIDE the response (Response / Response.json / json(...) / res.json(...)); a helper's own `return data.access_token` is not a response, or a JWT / link built in the function (the word "token" in a message does not count). */
const RETURNS_TOKEN_RE = new RegExp(`(?:\\bResponse(?:\\.json)?\\s*\\(|\\b\\w*[jJ]son\\w*\\s*\\(|\\b\\w*[rR]esponse\\w*\\s*\\(|\\bres(?:ponse)?\\s*\\.\\s*(?:json|send|end)\\s*\\(|\\bc\\.json\\s*\\()[^;]{0,240}?(?:\\b(?:${TOKEN_KEYS})\\b\\s*(?:[:,}]|\\))|\\.\\s*(?:${TOKEN_KEYS})\\b|\\b(?:client_?secret|api_?key)\\s*:)`, 'i');
const MINTS_TOKEN_RE = /auth\.admin\.generateLink|\bgenerateLink\s*\(|auth\.admin\.createSession|\bcreateSession\s*\(|\bnew\s+SignJWT\b|grant_type|client_credentials|\/oauth2?\/|\/token\b|\bSignJWT\b|\bjwt\.sign\s*\(|\bgenerate(?:Access)?Token\b|\bcreateSignedToken\b|\bgetAccessToken\s*\(/i;
/** Endpoints that are public by design (health checks, feeds, unsubscribe links, webhooks). */
// whole name parts only: `admin-replay-feedback` is not a feed, `mapping-tool` is not a ping, `blog-sync` is not an og- image
const PUBLIC_NAME_RE = /(?:webhook|health|public|unsubscribe|redirect|pixel|sitemap)|(?:^|[-_])(?:ping|og|rss|feed)(?:$|[-_])/i;
const GUEST_FLOW_NAME_RE = /(?:^|[-_])(?:coupon|promo|voucher|guest|checkout|order|cart|booking|quote|waitlist|subscribe|newsletter|contact)(?:$|[-_])/i;

/** Flows that must work without a session: sign-up, password reset, OAuth callback, unsubscribe link, email confirm. */
const PUBLIC_FLOW_NAME_RE = /(?:^|[-_])(?:sign-?up|register|login|sign-?in|password|reset|forgot|unsubscribe|verify|confirm|oauth|callback|magic-?link|invite|accept|coupon|promo|voucher|guest|checkout|order|cart|booking|quote|waitlist|subscribe|newsletter|contact)(?:$|[-_])/i;
/** ... that read the one-time value the flow is built on (OAuth state/code, an emailed token, an OTP, the email). */
const ONE_TIME_INPUT_RE = /searchParams\.get\(\s*['"`](?:state|token|code|otp|email)['"`]|\{[^}]*\b(?:state|token|code|otp|email)\b[^}]*\}\s*=\s*(?:await\s+)?(?:req|request)\.json\s*\(|\b(?:body|payload|input)\??\.(?:state|token|code|otp|email)\b/;
const HARD_PUBLIC_NAME_RE = /(?:^|[-_])(?:unsubscribe|webhook|webhooks|public)(?:$|[-_])/i;
const OPAQUE_TOKEN_INPUT_RE = /searchParams\.get\(\s*['"`](?:state|token|code|otp)['"`]/;
const RATE_LIMIT_RE = /rate[-_ ]?limit|ratelimit|too many requests|\b429\b|\bthrottle|\.rpc\s*\(\s*['"`][\w.]*(?:rate|throttle)\w*['"`]/i;
const CAPTCHA_RE = /turnstile|hcaptcha|recaptcha|captcha|siteverify|challenges\.cloudflare\.com/i;
const ORIGIN_ALLOWLIST_RE = /\b(?:ALLOWED_ORIGINS?|allowedOrigins?|ORIGIN_ALLOW\w*)\b|headers\.get\(\s*['"`]origin['"`]\s*\)[\s\S]{0,160}?(?:includes|has|indexOf|startsWith|endsWith|\.test)\b/i;
const HONEYPOT_RE = /honeypot|honey_?pot|trap_?field|bot_?field/i;
/** Lead / contact / feedback style intake forms: public by design. */
const LEAD_NAME_RE = /(?:^|[-_])(?:lead|leads|inquiry|enquiry|sponsor|feedback|contact|reply|apply|application|rsvp|survey|waitlist|interest|demo|hold|holds)(?:$|[-_])/i;
/** Maintenance / cron sweeps. */
const CLEANUP_NAME_RE = /(?:^|[-_])(?:clean|cleanup|expire|expired|expiry|sweep|prune|gc|cron|maintenance|release|housekeeping|reap)(?:$|[-_])/i;
/** Admin / maintenance tools by name: they act on everyone's data and are meant for the owner only (not password-reset flows). */
const ADMIN_ACTION_NAME_RE = /(?:^|[-_])admin(?:$|[-_])|(?:^|[-_])(?:replay|backfill|seed|migrate|migration|resync|reindex|rebuild|repair|purge|reset)(?:$|[-_])/i;
const PASSWORD_FLOW_NAME_RE = /pass(?:word|wd)?[-_]?reset|reset[-_]?pass|forgot|recover/i;
/** Names that wipe everything. */
const DESTROY_ALL_NAME_RE = /(?:^|[-_])(?:delete|destroy|wipe|purge|drop|truncate|reset|clear|clean|remove|nuke)[-_]?(?:all|everything|database|db|data|users|accounts?)(?:$|[-_])|(?:^|[-_])delete[-_]?(?:account|user)s?(?:$|[-_])/i;
/** Paid model APIs: an unauthenticated function calling these with the owner's key lets anyone spend the owner's money. */
const PAID_API_RE = /api\.openai\.com|api\.anthropic\.com|generativelanguage\.googleapis\.com|api\.groq\.com|api\.mistral\.ai|api\.cohere\.(?:ai|com)|api\.deepseek\.com|openrouter\.ai|api\.together\.xyz|api\.perplexity\.ai|api\.replicate\.com|api\.x\.ai|api\.elevenlabs\.io|api\.stability\.ai|ai\.gateway\.lovable|\bnew\s+(?:OpenAI|Anthropic|GoogleGenerativeAI|GoogleGenAI|Groq|Mistral|Cohere|Replicate)\s*\(|\bfrom\s+['"](?:npm:)?(?:openai|@anthropic-ai\/sdk|@google\/generative-ai|@google\/genai)/i;
const MAIL_API_RE = /api\.resend\.com|\bnew\s+Resend\s*\(|api\.sendgrid\.com|@sendgrid\/mail|api\.mailgun\.net|api\.postmarkapp\.com|api\.brevo\.com|api\.sendinblue\.com|nodemailer|api\.mailjet\.com/i;
const SMS_PUSH_API_RE = /api\.twilio\.com|\bnew\s+Twilio\s*\(|\btwilio\s*\(|api\.onesignal\.com|fcm\.googleapis\.com|\bweb-?push\b|exp\.host\/--\/api\/v2\/push|api\.vonage\.com|rest\.nexmo\.com|api\.messagebird\.com|graph\.facebook\.com\/[^'"`\s]*messages|api\.telegram\.org\/bot|sns\.[\w-]+\.amazonaws\.com|\bSNSClient\b|\bPublishCommand\b/i;
const MAIL_NAME_RE = /(?:^|[-_])(?:send|email|mail|invite|invitation|notify|notification|notifications|sms|push|whatsapp|text|message|alert)(?:$|[-_])/i;
const REQ_BODY_DESTRUCT_RE = /(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?(?:req|request)\.json\s*\(|(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:body|payload|input)\b/g;

/** Names of values the caller put in the request body (destructured from req.json(), or `body.x`). */
function bodyNames(source: string): Set<string> {
  const out = new Set<string>();
  for (const m of source.matchAll(REQ_BODY_DESTRUCT_RE)) {
    for (const part of (m[1] ?? m[2] ?? '').split(',')) {
      const n = part.split(':').pop()!.split('=')[0]!.trim();
      if (/^[A-Za-z_$][\w$]*$/.test(n)) out.add(n);
    }
  }
  for (const m of source.matchAll(/\b(?:body|payload|input)\.([A-Za-z_$][\w$]*)/g)) out.add(m[0]);
  return out;
}

/** Service-role query keyed by an owner column compared with a caller-supplied id (other users' rows, picked by the caller). */
function keyedByClientId(source: string): boolean {
  const names = bodyNames(source);
  if (!names.size) return false;
  for (const m of source.matchAll(/\.(?:eq|match)\s*\(\s*(?:['"`]([\w.]+)['"`]\s*,\s*([A-Za-z_$][\w$.]*)|\{\s*(\w+)\s*:\s*([A-Za-z_$][\w$.]*))/g)) {
    const col = (m[1] ?? m[3] ?? '').toLowerCase();
    const val = m[2] ?? m[4] ?? '';
    if (/(?:^|_)(?:user|owner|customer|account|profile|member|author|created_by)(?:_?id)?$|^uid$/.test(col) && names.has(val)) return true;
  }
  return false;
}

/** Rate limit keyed on the caller's address (x-forwarded-for / cf-connecting-ip / x-real-ip / a client-ip helper). */
const IP_KEY_RE = /x-forwarded-for|cf-connecting-ip|x-real-ip|true-client-ip|\b(?:client|remote|caller|req)?_?ip(?:Address|_address)?\b|getClientIp|clientIp/i;
/** Input validation on the request value: a length cap, a format test, a schema parse, an allowlist lookup. */
const INPUT_VALIDATION_RE = /\.length\s*(?:>|>=|<|<=)\s*\d+|\.slice\s*\(\s*0\s*,\s*\d+|\.(?:test|safeParse|parse)\s*\(|\b(?:z|zod|v|yup|Joi)\.\w+\(|\b(?:ALLOWED|VALID|SUPPORTED)_\w+\.(?:includes|has)\s*\(|\bvalidate\w*\s*\(/;
/** An abuse limit the caller cannot skip: per-IP rate limiting plus validation of the input it sends. */
export function boundedPublicUse(source: string): boolean {
  return RATE_LIMIT_RE.test(source) && IP_KEY_RE.test(source) && INPUT_VALIDATION_RE.test(source);
}

/** Controls that make an open endpoint plausibly intentional (abuse protection, not authentication). */
export function publicProtections(source: string): string[] {
  const out: string[] = [];
  if (CAPTCHA_RE.test(source)) out.push('captcha verification');
  if (RATE_LIMIT_RE.test(source)) out.push('rate limiting');
  if (ORIGIN_ALLOWLIST_RE.test(source)) out.push('an origin allowlist');
  if (HONEYPOT_RE.test(source)) out.push('a honeypot field');
  return out;
}

/** The function reads or writes tables that hold people's accounts, sessions, credentials, messages or money. */
const USER_DATA_TABLE_RE = /\.from\(\s*['"`][\w.]*(?:session|user|account|profile|token|auth|credential|password|member|customer|order|payment|invoice|message|subscription|wallet|secret|key)[\w.]*['"`]|auth\.admin\./i;
function touchesUserData(source: string): boolean {
  return USER_DATA_TABLE_RE.test(source);
}

function isMailRelay(name: string, source: string): boolean {
  return ((MAIL_API_RE.test(source) || SMS_PUSH_API_RE.test(source)) && (MAIL_NAME_RE.test(name) || /\.emails\.send\s*\(/.test(source))) || (/^send[-_]/i.test(name) && /Deno\.env\.get|process\.env/.test(source) && /\bfetch\s*\(/.test(source) && relayFullyClientControlled(source));
}

/** Recipient and content both come straight from the request. */
function relayFullyClientControlled(source: string): boolean {
  const names = [...bodyNames(source)].map((n) => n.replace(/^\w+\./, ''));
  const has = (re: RegExp) => names.some((n) => re.test(n));
  return has(/^(?:to|recipient|recipients|email|to_?email|emails|phone|to_?phone|phone_?number|mobile|number|to_?number|device_?tokens?|push_?tokens?|player_?ids?|fcm_?tokens?|chat_?id)$/i) && has(/^(?:subject|html|body|text|message|content|title|notification|template|data)$/i);
}

function balancedCall(source: string, open: number): string {
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    const ch = source[i];
    if (ch === '(') depth++;
    else if (ch === ')' && --depth === 0) return source.slice(open, i + 1);
  }
  return source.slice(open, open + 400);
}

/** A database call (filter, write or rpc) whose arguments include a value the caller sent (request body field, query-string value). */
function clientDrivenDb(source: string): boolean {
  const names = [...bodyNames(source)].map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const reqRe = new RegExp(`\\b(?:body|payload|input)\\b|searchParams|\\breq(?:uest)?\\.(?:json|formData)\\s*\\(${names.length ? `|(?<![\\w$.])(?:${names.join('|')})(?![\\w$])` : ''}`);
  for (const m of source.matchAll(/\.(?:eq|neq|in|match|insert|update|upsert|delete|rpc|filter|or|ilike|like|contains)\s*\(/g)) {
    if (reqRe.test(balancedCall(source, m.index! + m[0].length - 1))) return true;
  }
  return false;
}

/** Keys that grant a role, an admin flag or permissions when written to a user record. */
const PRIVILEGE_KEY_RE = /\b(?:role|roles|user_?role|is_?admin|is_?super_?admin|is_?staff|admin|superuser|permissions?|app_metadata|plan|tier)\b/g;
const ADMIN_USER_API_RE = /\.auth\.admin\.(?:createUser|updateUserById|inviteUserByEmail)\s*\(|\.from\s*\(\s*['"`](?:auth\.users|users|user_roles?|roles?|admins?|profiles?|members?|memberships?|permissions?|user_permissions?)['"`]\s*\)\s*\.(?:insert|upsert|update)\s*\(/g;

/**
 * Proof of a privilege grant: a service-role write to a user / role record, or an auth.admin create / update / invite call, whose role / admin flag /
 * app_metadata value is taken from the request body. Whoever calls the function chooses their own privileges.
 */
export function privilegeGrantFromRequest(source: string): boolean {
  const names = [...bodyNames(source)];
  if (names.length === 0) return false;
  const refsRequest = (text: string): boolean => names.some((n) => new RegExp(`(?<![\\w$.])${n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w$])`).test(text)) || /\b(?:body|payload|input)\b/.test(text);
  for (const m of source.matchAll(ADMIN_USER_API_RE)) {
    const args = balancedCall(source, m.index! + m[0].length - 1);
    for (const k of args.matchAll(PRIVILEGE_KEY_RE)) {
      const after = args.slice(k.index! + k[0].length);
      const val = /^\s*:\s*([^,}\n]+)/.exec(after);
      if (val) {
        if (refsRequest(val[1]!)) return true;
        // `app_metadata: { role }`: look inside the object
        if (/^\s*:\s*\{/.test(after) && refsRequest(balancedBraces(after.slice(after.indexOf('{'))))) return true;
      } else if (names.includes(k[0])) return true; // shorthand `{ role }` where role came from the body
    }
  }
  return false;
}

function balancedBraces(text: string): string {
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}' && --depth === 0) return text.slice(0, i + 1);
  }
  return text.slice(0, 300);
}

export type EdgeAuthKind = 'no-auth' | 'token-vending' | 'token-gated';
export interface EdgeAuthVerdict {
  kind: EdgeAuthKind;
  severity: 'critical' | 'warning' | 'info';
  service: boolean;
  writes: boolean;
  secrets: string[];
  /** A public-by-design flow (sign-up, OAuth / email link, coupon, guest checkout) that reads an opaque one-time value or is rate limited. */
  publicFlow?: boolean;
  /** Abuse controls found in the code (captcha, rate limit, origin allowlist, honeypot); the endpoint is probably public on purpose. */
  protections?: string[];
  /** Why the severity stayed high or was raised: 'paid-api', 'destroy-all', 'client-keyed', 'mail-relay'; 'unrecognized-auth' when an auth-like construct exists that was not validated (warning at most). */
  reason?: string;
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
  if (handlerDisabled(source, `edge-verdict:${name}`)) return { kind: 'no-auth', severity: 'info', service, writes: false, secrets, reason: 'disabled' };
  // a forwarded caller JWT keeps queries under RLS as the caller
  if (!service && /global\s*:\s*\{\s*headers\s*:\s*\{\s*Authorization/i.test(source) && /\.from\s*\(/.test(source)) return null;
  const dbWrites = DB_WRITE_RE.test(source);
  const upstreamWrite = UPSTREAM_WRITE_RE.test(source);
  const writes = dbWrites || upstreamWrite;
  const vends = (secrets.length > 0 || (service && /generateLink|createSession|SignJWT/.test(source))) && MINTS_TOKEN_RE.test(source) && RETURNS_TOKEN_RE.test(source);
  const publicName = PUBLIC_NAME_RE.test(name);
  if (g.capabilityToken) return { kind: 'token-gated', severity: 'info', service, writes, secrets };
  const authLike = hasAuthLikeConstruct(source);
  // Whoever calls decides their own role: a service-role write of a role / admin flag taken from the request, with no caller check anywhere.
  if (service && !authLike && privilegeGrantFromRequest(source)) return { kind: 'no-auth', severity: 'critical', service, writes: true, secrets, reason: 'privilege-grant' };
  // Credits / balance / plan changed through the service role for an account id the request names, with no caller check.
  if (service && !authLike && privilegedColumnWrite(source)) return { kind: 'no-auth', severity: 'critical', service, writes: true, secrets, reason: 'client-keyed' };
  if (vends) return { kind: 'token-vending', severity: publicName && !/token|auth|session|login|credential/i.test(name) ? 'warning' : authLike ? 'warning' : 'critical', service, writes, secrets, ...(authLike ? { reason: 'unrecognized-auth' } : {}) };
  const publicFlow = PUBLIC_FLOW_NAME_RE.test(name) && (ONE_TIME_INPUT_RE.test(source) || RATE_LIMIT_RE.test(source));
  if (publicName) return { kind: 'no-auth', severity: 'info', service, writes, secrets, publicFlow };
  // A send-email / send-sms / send-notification function whose recipient and content come from the request is an open relay, whatever its sign-up-sounding name says.
  const openRelay = !HARD_PUBLIC_NAME_RE.test(name) && isMailRelay(name, source) && relayFullyClientControlled(source) && !RATE_LIMIT_RE.test(source);
  // a public-by-design endpoint (callback / unsubscribe / webhook by name, or a public flow reading an opaque one-time token) is a review item
  if (!openRelay && (HARD_PUBLIC_NAME_RE.test(name) || publicFlow || OPAQUE_TOKEN_INPUT_RE.test(source))) return { kind: 'no-auth', severity: 'info', service, writes, secrets, publicFlow };
  const guest = GUEST_FLOW_NAME_RE.test(name) || LEAD_NAME_RE.test(name);
  const protections = publicProtections(source);
  const paidApi = secrets.length > 0 && PAID_API_RE.test(source);
  const destroyAll = service && DESTROY_ALL_NAME_RE.test(name) && /\.delete\s*\(|\.rpc\s*\(|auth\.admin\.delete/.test(source);
  const clientKeyed = service && keyedByClientId(source);
  const relay = isMailRelay(name, source);
  let severity: EdgeAuthVerdict['severity'];
  let reason: string | undefined;
  if (paidApi) {
    // a per-IP rate limit plus input validation bounds what an anonymous caller can spend: review it, but it is not proven abuse
    severity = boundedPublicUse(source) ? 'warning' : 'critical';
    reason = 'paid-api';
  } else if (destroyAll) {
    severity = 'critical';
    reason = 'destroy-all';
  } else if (clientKeyed) {
    severity = 'critical';
    reason = 'client-keyed';
  } else if (relay) {
    // an open mail relay: critical only when recipient and content are fully caller-controlled and nothing limits it
    const open = (relayFullyClientControlled(source) || (service && clientDrivenDb(source))) && protections.length === 0;
    severity = open ? 'critical' : 'warning';
    reason = 'mail-relay';
  } else if (service && ADMIN_ACTION_NAME_RE.test(name) && !PASSWORD_FLOW_NAME_RE.test(name)) {
    // An admin / maintenance tool (admin-*, replay, backfill, seed, migrate, reset) that holds the service-role key and checks no caller: whoever has the public anon key can run it.
    severity = 'critical';
    reason = 'admin-action';
  } else if (protections.length > 0 || (CLEANUP_NAME_RE.test(name) && !touchesUserData(source)) || guest) {
    severity = 'warning';
  } else if (service) {
    // a service-role write with no caller check is critical (read-only stays a warning); a client-keyed lookup is the clearest proof
    severity = writes ? 'critical' : 'warning';
    if (clientDrivenDb(source)) reason = 'client-keyed';
  } else severity = dbWrites || (upstreamWrite && BODY_RE.test(source)) ? 'critical' : 'warning';
  // Unknown auth shape cannot be critical: something that looks like a caller check exists but was not positively validated.
  if (severity === 'critical' && authLike) {
    severity = 'warning';
    reason = 'unrecognized-auth';
  }
  if (!reason && AUTH_HEADER_RE.test(source) && authHeaderPresenceOnly(source)) reason = 'presence-only';
  return { kind: 'no-auth', severity, service, writes, secrets, protections, reason };
}
