/**
 * Supabase Edge Functions (Deno), file-level checks that complement `edge-function-no-auth` (which reads supabase/config.toml):
 *  - edge-function-no-auth: the function creates a service-role client (or writes with one) but never authenticates the caller
 *    (no auth.getUser / JWT verification / webhook signature / shared-secret check). The gateway's default verify_jwt only proves
 *    the caller holds the public anon key, which every visitor has.
 *  - supabase-filter-injection: request-controlled table name, `.or()` filter string or column reaches the query builder.
 * Public-by-design names (webhook, cron, callback, ...) are downgraded; CORS `*` next to a service-role client is called out.
 */
import type { Finding } from '../../types';
import { comparesSecretEnv } from './secretCompare';
import { webFinding } from '../web/common';
import { isJsPath, isTainted, lineOf, parseCached, scopeChain, snippet, unwrap, walk, calleeName, type N } from '../web/taint';
import { hasValueGuard } from './common';

const FN_RE = /(?:^|\/)supabase\/functions\/([^/]+)\/(?!.*__tests__)[^/]+\.(?:[cm]?[jt]sx?)$/;
const SERVICE_RE = /SERVICE_ROLE|serviceRole|service_role|SUPABASE_SERVICE_KEY|supabaseAdmin\b|createAdminClient/;
const AUTH_CHECK_RE =
  /\.auth\.getUser\s*\(|\.auth\.getClaims\s*\(|\bgetUser\s*\(\s*(?:token|jwt)|\bjwtVerify\s*\(|\bjwt\.verify\s*\(|\bverify\s*\(\s*(?:token|jwt)|constructEvent(?:Async)?\s*\(|\bwebhooks?\.|timingSafeEqual|svix|\bverifySignature|crypto\.subtle\.(?:verify|sign)|\bhmac\b|createHmac|x-webhook-secret|webhook[-_]?secret|cron[-_]?secret|CRON_SECRET|x-cron|x-signature|stripe-signature|x-hub-signature|x-supabase-signature|x-shopify-hmac|WEBHOOK_SECRET|INTERNAL_SECRET|API_SECRET|\bgetSession\s*\(|auth\.admin\.getUserById|verifyAuth|requireAuth|authenticate\w*\s*\(|checkAuth|assertUser|getAuthUser|requireUser|\brequire(?:Admin|Moderator|Staff|Auth|User|Role|Mobile|Service|Session|Client|Caller|Org)\w*\s*\(|(?:Admin|Auth|Role|Permission)Guard|\bverif(?:y|icar)\w*(?:token|jwt|auth)\w*\s*\(|\b(?:protect|authorize|authorise)\w*\s*\(|isAuthenticated|ensureLoggedIn|withAuth|checkPermission|assertAdmin/i;
/** The caller's Authorization header is read at all: the function does some check of its own (a service-key compare, a custom token). */
const AUTH_HEADER_RE = /headers\.get\(\s*['"]authorization['"]\s*\)|headers\.get\(\s*['"]x-(?:api|service|internal)[-\w]*key['"]\s*\)|\.headers\s*\[\s*['"]authorization['"]\s*\]/i;
const INTERNAL_NAME_RE = /(?:log|monitor|track|analytic|metric|audit|queue|worker|job|notif|digest|refresh|cleanup|expire|detect|sync|diagnostic|health|validation|chat|widget|search|analy[sz]|generat|summar|embed|extract|fetch|gemini|openai|vector|agent|scrap|translate|reset|forgot|otp|magic)/i;
/** A privileged write: update / delete / upsert, auth.admin, a money- or role-named rpc, or an insert into an account-like table. */
const PRIV_WRITE_RE = /\.(?:update|delete|upsert)\s*\(|auth\.admin\.|\.rpc\s*\(\s*['"][^'"]*(?:credit|balance|admin|role|grant|deduct|payment|subscri|refund)|\.from\(\s*['"](?:profiles?|users?|credits?|payments?|orders?|subscriptions?|roles?|wallets?|transactions?|accounts?)['"]\s*\)\s*\.insert/i;
const BODY_RE = /\breq(?:uest)?\.(?:json|formData|text)\s*\(|searchParams\.get\(/;
const FORWARDS_AUTH_RE = /global\s*:\s*\{\s*headers\s*:\s*\{\s*Authorization/i;
const PUBLIC_NAME_RE = /(?:webhook|callback|cron|schedule|health|ping|public|unsubscribe|oauth|redirect|stripe|hook|sign-?up|waitlist|subscribe|contact|track|pixel|og-|image|sitemap|rss|feed|cleanup|sync)/i;
const WRITE_RE = /\.(?:insert|update|delete|upsert)\s*\(|\.rpc\s*\(|auth\.admin\.|\.storage\b[\s\S]{0,60}\.(?:upload|remove)\s*\(/;
const CORS_STAR_RE = /Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]|'Access-Control-Allow-Origin'\s*:\s*'\*'/;

function lineOfRe(source: string, re: RegExp): number {
  const m = re.exec(source);
  return m ? source.slice(0, m.index).split('\n').length : 1;
}

export function edgeFunctionNoAuth(relPath: string, source: string): Finding[] {
  const m = FN_RE.exec(relPath);
  if (!m || m[1]!.startsWith('_')) return [];
  if (!isJsPath(relPath) || !/\bDeno\.serve\b|\bserve\s*\(/.test(source)) return [];
  if (!SERVICE_RE.test(source) || !/createClient\s*\(/.test(source)) return [];
  if (AUTH_CHECK_RE.test(source) || AUTH_HEADER_RE.test(source) || comparesSecretEnv(source)) return [];
  if (/(?:^|\n)\s*import[^\n]*['"]\.\.?\/(?:_shared|\.\.\/_shared)/.test(source) && /\b(?:auth|guard|verify)\w*\s*\(/i.test(source)) return [];
  const name = m[1]!;
  const writes = WRITE_RE.test(source);
  const publicName = PUBLIC_NAME_RE.test(name);
  const star = CORS_STAR_RE.test(source);
  // critical: a privileged write driven by a request body, on an endpoint whose name does not look like a background / logging job
  const severity = publicName ? 'info' : PRIV_WRITE_RE.test(source) && BODY_RE.test(source) && !INTERNAL_NAME_RE.test(name) ? 'critical' : 'warning';
  const line = lineOfRe(source, SERVICE_RE);
  return [
    webFinding({
      rule: 'edge-function-no-auth',
      title: `Edge Function "${name}" uses the service-role key and never checks who is calling`,
      severity,
      file: relPath,
      line,
      description:
        `Anyone who has your public anon key (it ships in your web app) can call /functions/v1/${name} and the function will ${writes ? 'change' : 'read'} data with the service-role key, which bypasses every RLS policy. ` +
        'Nothing in the function checks the caller (no supabase.auth.getUser(), no JWT verification, no webhook signature or shared secret).' +
        (star ? ' It also answers CORS preflights for any origin (*), so any web page can drive it from a visitor\'s browser.' : '') +
        (publicName ? ' The name suggests a public endpoint (webhook, cron, callback), so this is a review item.' : ''),
      recommendation:
        "Authenticate inside the function before using the admin client: create a client with the caller's Authorization header (global: { headers: { Authorization: req.headers.get('Authorization')! } }), call auth.getUser(), return 401 when there is no user, and scope every query to that user's id. For webhooks, verify the provider's signature; for cron, compare a shared secret.",
      cwe: 'CWE-306',
      owasp: 'A07:2025',
      evidence: source.split('\n')[line - 1]?.trim().slice(0, 140),
    }),
  ];
}

const QUERY_BUILDER_METHODS = new Set(['or', 'filter', 'not', 'match']);

/** `.from(<request value>)` and `.or(<request-built filter>)` on a Supabase client inside an edge function. */
export function supabaseFilterInjection(relPath: string, source: string): Finding[] {
  const m = FN_RE.exec(relPath);
  if (!m || !isJsPath(relPath) || !/\.from\s*\(|\.or\s*\(|\.filter\s*\(/.test(source) || !/createClient\s*\(/.test(source)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const service = SERVICE_RE.test(source);
  const out: Finding[] = [];
  const seen = new Set<number>();
  walk(ast.program, (n, ancestors) => {
    if (n.type !== 'CallExpression' || !n.arguments[0]) return;
    const callee = unwrap(n.callee);
    if (callee.type !== 'MemberExpression' || callee.computed) return;
    const method = calleeName(n)!;
    const isFrom = method === 'from' || method === 'rpc';
    if (!isFrom && !QUERY_BUILDER_METHODS.has(method)) return;
    // the receiver chain must start at a client-looking identifier
    let root: N = callee.object;
    for (let i = 0; i < 20 && root; i++) {
      const r = unwrap(root);
      if (r.type === 'CallExpression') root = r.callee;
      else if (r.type === 'MemberExpression') root = r.object;
      else {
        root = r;
        break;
      }
    }
    const rootName = root?.type === 'Identifier' ? root.name : '';
    if (!/^(?:supabase|supa|sb|client|admin|db|supabaseAdmin|supabaseClient|adminClient|serviceClient|svc)\w*$/i.test(rootName)) return;
    const arg = n.arguments[0];
    const chain = scopeChain(ancestors, ast);
    if (!isTainted(arg, chain)) return;
    // a literal-prefix .or(`user_id.eq.${id}`) still lets the caller append `,id.neq.0`: report only when the value is the whole filter or table
    if (hasValueGuard(n, [arg], ancestors, ast)) return;
    const line = lineOf(n);
    if (seen.has(line)) return;
    seen.add(line);
    const what = isFrom ? (method === 'rpc' ? 'function name' : 'table name') : 'filter string';
    out.push(
      webFinding({
        rule: 'supabase-filter-injection',
        title: `Request-controlled ${what} reaches the Supabase query builder in an Edge Function`,
        severity: service && isFrom ? 'critical' : 'warning',
        file: relPath,
        line,
        description: `The ${what} comes from the request. ${isFrom ? 'A caller can pick any table or function to read or change' : 'A caller can append extra PostgREST conditions (",id.neq.0") to widen the result'}${service ? ', and the service-role client skips RLS so nothing else limits it' : ''}.`,
        recommendation: isFrom
          ? 'Map the request value to a fixed allowlist of table / function names before calling .from() / .rpc().'
          : 'Build filters with the typed helpers (.eq(), .in(), .ilike() with a pattern you construct) instead of passing a request string to .or() / .filter(), and validate the value.',
        cwe: 'CWE-943',
        owasp: 'A05:2025',
        evidence: snippet(source, n),
      }),
    );
  });
  return out;
}

