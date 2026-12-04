/**
 * Supabase Edge Functions (Deno), file-level checks that complement `edge-function-no-auth` (which reads supabase/config.toml):
 *  - edge-function-no-auth: the function creates a service-role client (or writes with one) but never authenticates the caller
 *    (no auth.getUser / JWT verification / webhook signature / shared-secret check). The gateway's default verify_jwt only proves
 *    the caller holds the public anon key, which every visitor has.
 *  - supabase-filter-injection: request-controlled table name, `.or()` filter string or column reaches the query builder.
 * Public-by-design names (webhook, cron, callback, ...) are downgraded; CORS `*` next to a service-role client is called out.
 */
import type { Finding } from '../../types';
import { SERVICE_RE, edgeAuthVerdict, type EdgeAuthVerdict } from './edgeAuth';
import { webFinding } from '../web/common';
import { isJsPath, isTainted, lineOf, parseCached, scopeChain, snippet, unwrap, walk, calleeName, type N } from '../web/taint';
import { hasValueGuard } from './common';

const FN_RE = /(?:^|\/)supabase\/functions\/([^/]+)\/(?!.*__tests__)[^/]+\.(?:[cm]?[jt]sx?)$/;
const CORS_STAR_RE = /Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]|'Access-Control-Allow-Origin'\s*:\s*'\*'/;

function lineOfRe(source: string, re: RegExp): number {
  const m = re.exec(source);
  return m ? source.slice(0, m.index).split('\n').length : 1;
}

/** Finding for one verdict (shared by the file-level check here and the config.toml check in supabase/edgeFunctions.ts). */
export function edgeAuthFinding(name: string, relPath: string, line: number, evidence: string | undefined, v: EdgeAuthVerdict, star: boolean, extra = ''): Finding {
  const url = `/functions/v1/${name}`;
  const secretsText = v.secrets.length ? ` (it reads ${v.secrets.slice(0, 3).join(', ')} from the environment)` : '';
  if (v.kind === 'token-vending') {
    return webFinding({
      rule: 'edge-function-token-vending',
      title: `Edge Function "${name}" hands out access tokens minted with your app secrets to any caller`,
      severity: v.severity,
      file: relPath,
      line,
      description:
        `Anyone with your public anon key (it ships in your web app) can call ${url} and receive a working credential obtained with the app's own client secret${secretsText}. ` +
        'The function never checks who is asking, so the token (and everything it unlocks in the third-party service) is available to every visitor and bot.' +
        extra,
      recommendation:
        "Require a signed-in user first (const { data: { user } } = await supabase.auth.getUser(); if (!user) return 401), scope the token to that user's own resource and the shortest lifetime, and rate limit the endpoint. Better, make the upstream call on the server and never return the app-level token to the browser.",
      cwe: 'CWE-306',
      owasp: 'A07:2025',
      evidence,
    });
  }
  if (v.kind === 'token-gated') {
    return webFinding({
      rule: 'edge-function-token-gated',
      title: `Edge Function "${name}" is public but gated by a looked-up token`,
      severity: 'info',
      file: relPath,
      line,
      description:
        `${url} can be called without signing in, but it validates a request token against the database and checks expiry or revocation before acting, which is a capability check rather than a missing auth check. ` +
        'Confirm the token is long and random (128+ bits), single purpose, and that the endpoint is rate limited so tokens cannot be guessed or the lookup abused.' +
        extra,
      recommendation: 'Add rate limiting (per IP and per token), return the same error for unknown, expired and revoked tokens, and keep tokens out of logs.',
      cwe: 'CWE-306',
      owasp: 'A07:2025',
      evidence,
    });
  }
  const what = v.service ? 'with the service-role key, which bypasses every RLS policy' : `with your server-side secrets${secretsText}`;
  return webFinding({
    rule: 'edge-function-no-auth',
    title: v.service ? `Edge Function "${name}" uses the service-role key and never checks who is calling` : `Edge Function "${name}" calls other services with your secrets and never checks who is calling`,
    severity: v.severity,
    file: relPath,
    line,
    description:
      `Anyone who has your public anon key (it ships in your web app, and it satisfies verify_jwt = true) can call ${url} and the function will ${v.writes ? 'change data or call upstream services' : 'read data or call upstream services'} ${what}. ` +
      (v.reason === 'unrecognized-auth' ? 'The function has an auth-like construct, but its shape was not recognised as a complete caller check.' : 'Nothing in the function checks the caller (no supabase.auth.getUser() or getSession(), no JWT verification, no webhook signature, no shared-secret header, no looked-up token).') +
      (star ? " It also answers CORS preflights for any origin (*), so any web page can drive it from a visitor's browser." : '') +
      (v.reason === 'presence-only' ? ' The function reads the Authorization header but only checks that it exists or starts with "Bearer": the token is never validated, so any made-up string passes.' : '') +
      (v.reason === 'unrecognized-auth' ? ' Auth present but unrecognized shape; verify manually: the function has something that looks like a caller check (an auth call, a forwarded Authorization header, a secret header, an auth helper or a wrapper with an auth option) that this scan could not confirm rejects anonymous callers.' : '') +
      (v.reason === 'admin-action' ? ` The function's name says it is an admin / maintenance tool (${name}): it holds the service-role key and acts on everyone's data, and nothing checks that the caller is an admin, so anyone with the public anon key can run it.` : '') +
      (v.reason === 'privilege-grant' ? ` Proof: the function writes a role, admin flag or app_metadata value taken from the request body to a user record through the service-role key, and nothing checks the caller, so anyone can make themselves (or any account) an admin.` : '') +
      (v.reason === 'disabled' ? ' The handler returns a "disabled / gone" response before doing any work, so the code below it never runs today: remove the dead code or the function, or add the caller check before re-enabling it.' : '') +
      (v.reason === 'mail-relay' ? ` This looks like an email relay (or an SMS / push sender): ${v.severity === 'critical' ? 'the recipient and the content both come from the request and nothing limits how often it can be called, so anyone can send mail from your domain and burn your mail quota.' : 'a caller can make it send mail through your mail API key, so check that the recipient and content are fixed or validated and that it is rate limited.'}` : '') +
      (v.protections?.length && v.severity !== 'critical' ? ` It has ${v.protections.join(', ')}, so it may be public on purpose (a lead form, guest checkout or maintenance job): confirm it only does what an anonymous visitor should be able to do.` : '') +
      extra,
    recommendation:
      "Authenticate inside the function before using the secrets: create a client with the caller's Authorization header (global: { headers: { Authorization: req.headers.get('Authorization')! } }), call auth.getUser(), return 401 when there is no user, and scope every query to that user's id. For webhooks, verify the provider's signature; for cron, compare a shared-secret header with a server-only env value; for public links, look up an unexpired, revocable token.",
    cwe: 'CWE-306',
    owasp: 'A07:2025',
    evidence,
  });
}

export function edgeFunctionNoAuth(relPath: string, source: string): Finding[] {
  const m = FN_RE.exec(relPath);
  if (!m || m[1]!.startsWith('_')) return [];
  if (!isJsPath(relPath)) return [];
  if (/(?:^|\n)\s*import[^\n]*['"]\.\.?\/(?:_shared|\.\.\/_shared)/.test(source) && /\b(?:auth|guard|verify)\w*\s*\(/i.test(source)) return [];
  const name = m[1]!;
  const v = edgeAuthVerdict(name, source);
  if (!v) return [];
  const line = lineOfRe(source, v.service ? SERVICE_RE : /Deno\.env\.get|process\.env/);
  return [edgeAuthFinding(name, relPath, line, source.split('\n')[line - 1]?.trim().slice(0, 140), v, CORS_STAR_RE.test(source))];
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

