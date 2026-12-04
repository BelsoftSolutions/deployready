/**
 * Proof for a route handler that anyone can use to delete or change other people's data:
 *  - it holds a service-role / admin database client (which bypasses Row-Level Security),
 *  - it performs a destructive write (`.delete()`, `.update()`, `.upsert()`) on rows chosen by an id taken from the request
 *    (JSON body, query string, route params),
 *  - and no call in the handler looks at who is asking (no auth / session / user / token / verify / role / cookies call, no auth header read).
 * Text-level taint-lite on the handler's own source; never cross-file.
 */
import { nameHasAuthWord } from './edgeAuth';

/** A service-role / admin client: its key bypasses RLS, so the database cannot refuse a caller either. */
const ADMIN_CLIENT_RE = /\bSUPABASE_SERVICE_(?:ROLE_)?KEY\b|\bSERVICE_ROLE(?:_KEY)?\b|\bserviceRole\w*\b|\bservice_role\b|\b(?:supabaseAdmin|supabase_admin|supabaseService|serviceSupabase|adminSupabase|adminClient|serviceClient|admin_client)\b|\b(?:createAdminClient|createServiceClient|createServiceRoleClient|getSupabaseAdmin|getAdminClient|getServiceClient)\s*\(/i;
/** Names that only build the admin client (their `admin` / `service` word is not a caller check). */
const CLIENT_BUILDER_RE = /^(?:createAdminClient|createServiceClient|createServiceRoleClient|getSupabaseAdmin|getAdminClient|getServiceClient|supabaseAdmin|supabaseService|adminClient|serviceClient|adminSupabase|serviceSupabase)$/;
const WRITE_RE = /\.(?:delete|update|upsert)\s*\(/;
const WRITE_ALL_RE = /\.(?:delete|update|upsert)\s*\(/g;
const EXTRA_AUTH_WORDS = new Set(['user', 'login', 'jwt', 'claims', 'bearer', 'credentials', 'cookie', 'cookies', 'signature', 'secret', 'apikey', 'identity', 'principal', 'login', 'sso']);

function stripNoise(text: string): string {
  return text
    .replace(/\/\*[\s\S]*?\*\//g, ' ')
    .replace(/(^|[^:])\/\/[^\n]*/g, '$1 ');
}

/** Names holding values the caller controls: body fields, query-string values, route params. Entries may be dotted (`params.id`, `body.id`). */
function requestNames(text: string): Set<string> {
  const out = new Set<string>();
  const addList = (list: string): void => {
    for (const part of list.split(',')) {
      const n = part.split(':').pop()!.split('=')[0]!.trim();
      if (/^[A-Za-z_$][\w$]*$/.test(n)) out.add(n);
    }
  };
  for (const m of text.matchAll(/(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?(?:\(?\s*(?:await\s+)?)?(?:req|request)\.(?:json|formData|text)\s*\(/g)) addList(m[1]!);
  for (const m of text.matchAll(/(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?(?:params|context\.params|ctx\.params|props\.params|req\.query|request\.query|req\.params|req\.body|request\.body|body)\b/g)) addList(m[1]!);
  for (const m of text.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?(?:\(?\s*await\s+)?(?:req|request)\.(?:json|formData|text)\s*\(\s*\)\s*\)?/g)) out.add(`${m[1]!}.`);
  for (const m of text.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*[^;\n]*\bsearchParams\.get\s*\(/g)) out.add(m[1]!);
  for (const m of text.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*[^;\n]*\bformData\.get\s*\(/g)) out.add(m[1]!);
  for (const m of text.matchAll(/(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?(?:params|context\.params|ctx\.params|req\.query|req\.params|req\.body|request\.body)\.\w+/g)) out.add(m[1]!);
  return out;
}

const DIRECT_REQUEST_EXPR_RE = /^(?:await\s+)?(?:(?:req|request)\.(?:query|params|body)\.\w+|(?:context\.|ctx\.|props\.)?params\.\w+|searchParams\.get\(|(?:req|request)\.nextUrl\.searchParams\.get\()/;

/** A value expression handed to `.eq()` / `.in()` / `.match()` is something the caller chose. */
function isRequestValue(expr: string, names: Set<string>): boolean {
  const e = expr.trim();
  if (DIRECT_REQUEST_EXPR_RE.test(e)) return true;
  const head = /^[A-Za-z_$][\w$]*/.exec(e)?.[0];
  if (!head) return false;
  if (names.has(head)) return true;
  return [...names].some((n) => n.endsWith('.') && e.startsWith(n));
}

/** Any call or header read in the handler that looks at who is asking. */
function looksAtCaller(text: string): boolean {
  if (/\.headers\.get\s*\(\s*['"`][^'"`]*(?:auth|token|secret|key|signature)/i.test(text) || /\bheaders\s*\(\s*\)/.test(text) || /\bcookies\s*\(\s*\)|\.cookies\b/.test(text)) return true;
  for (const m of text.matchAll(/([A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*)\s*\(/g)) {
    for (const part of m[1]!.split(/\s*\??\.\s*/)) {
      if (!part || CLIENT_BUILDER_RE.test(part)) continue;
      if (nameHasAuthWord(part) || part.split(/[_$]+|(?<=[a-z0-9])(?=[A-Z])/).some((w) => EXTRA_AUTH_WORDS.has(w.toLowerCase()))) return true;
    }
  }
  return false;
}

export interface DestructiveWrite {
  /** The `.delete()` / `.update()` line (1-based within the text). */
  line: number;
}

/**
 * The handler deletes / changes rows picked by a request-supplied id through a service-role / admin client and never looks at the caller.
 * `text` is the route file (a Next.js `route.ts` / `pages/api` handler module).
 */
export function destructiveAdminWrite(text: string): DestructiveWrite | null {
  const src = stripNoise(text);
  if (!ADMIN_CLIENT_RE.test(src) || !WRITE_RE.test(src)) return null;
  if (looksAtCaller(src)) return null;
  const names = requestNames(src);
  for (const m of src.matchAll(WRITE_ALL_RE)) {
    // Walk the chained call after the write: `.delete().eq('id', id)` / `.update({...}).match({ id })` / `.delete().in('id', ids)`.
    const tail = src.slice(m.index!, m.index! + 600);
    for (const c of tail.matchAll(/\.(?:eq|in|match|filter)\s*\(\s*(?:['"`]([\w.]+)['"`]\s*,\s*|\{\s*[\w'"]+\s*:\s*)([^)}]{1,120})/g)) {
      if (isRequestValue(c[2]!.replace(/\s*[,}]\s*$/, ''), names)) return { line: src.slice(0, m.index!).split('\n').length };
    }
    // Shorthand `.match({ id })`.
    for (const c of tail.matchAll(/\.match\s*\(\s*\{\s*(\w+)\s*[,}]/g)) if (names.has(c[1]!)) return { line: src.slice(0, m.index!).split('\n').length };
  }
  return null;
}

/** A column / field that holds what a user has paid for or is allowed to use: credits, balance, points, quota, plan, subscription, tier. */
const PRIV_KEY = String.raw`(?:\w*(?:credits?|balance|points|quota)\w*|plan(?:_\w+)?|subscription\w*|\w*_tier|tier|(?:tokens?|usage)_(?:remaining|balance|left|used|count))`;
const PRIV_PAYLOAD_RE = new RegExp(String.raw`['"\x60]?\b${PRIV_KEY}\b['"\x60]?\s*[:,}]`, 'i');
const PRIV_RPC_RE = /\.rpc\s*\(\s*['"`](?:[a-z_]*(?:increment|decrement|add|deduct|spend|use|grant|set|update|consume|top_?up|reset)[a-z_]*(?:credits?|balance|points|quota|tokens|plan|subscription)[a-z_]*|[a-z_]*(?:credits?|balance|points|quota)[a-z_]*)['"`]/i;
const PRIV_SQL_RE = new RegExp(String.raw`\bUPDATE\b[^;]{0,200}\bSET\b[^;]{0,200}\b${PRIV_KEY}\b`, 'i');
const DB_CLIENT_RE = /\b(?:prisma|knex|drizzle|mongoose|sequelize|firestore|pool|sql)\b|\bdb\s*\.\s*(?:update|execute|query|collection)\b/i;
const ID_KEY_RE = /^(?:\w*_)?(?:id|uid)$|^\w*(?:Id|ID)$|^(?:user|profile|account|owner|customer)\w*$/;

/**
 * An unauthenticated handler changes what a user may spend (credits, balance, points, quota, plan, subscription) on a row picked by an id the
 * request supplies (`profile_id`, `user_id`, `account_id` in the body, query or params), through a service-role / server database client,
 * and nothing in the handler looks at who is calling. Whoever calls it tops up (or drains) any account. Text-level, same function only.
 */
export function privilegedColumnWrite(text: string): DestructiveWrite | null {
  const src = stripNoise(text);
  const writes = /\.(?:update|upsert|insert|updateOne|updateMany|findOneAndUpdate|findByIdAndUpdate)\s*\(/.test(src) || PRIV_RPC_RE.test(src) || PRIV_SQL_RE.test(src) || /\.execute\s*\(|\.query\s*\(/.test(src);
  if (!writes || !(ADMIN_CLIENT_RE.test(src) || DB_CLIENT_RE.test(src))) return null;
  // The anon-key client is bound by Row-Level Security: not proof.
  if (/\bANON_KEY\b/.test(src) && !ADMIN_CLIENT_RE.test(src)) return null;
  if (looksAtCaller(src)) return null;
  const names = requestNames(src);
  if (names.size === 0 && !/\b(?:req|request)\.(?:query|params|body)\b|\bsearchParams\.get\s*\(/.test(src)) return null;
  const idFrom = (region: string): boolean => {
    for (const c of region.matchAll(/['"`]?([A-Za-z_$][\w$]*)['"`]?\s*(?::|,)\s*((?:await\s+)?[A-Za-z_$][\w$.]*(?:\.get\s*\(|\(\s*\))?)/g)) {
      if (ID_KEY_RE.test(c[1]!) && isRequestValue(c[2]!, names)) return true;
    }
    for (const c of region.matchAll(/[{,]\s*([A-Za-z_$][\w$]*)\s*(?=[,}])/g)) if (ID_KEY_RE.test(c[1]!) && names.has(c[1]!)) return true;
    // `${profile_id}` / `$1` with the id passed as a query parameter
    for (const c of region.matchAll(/\[\s*([^\]]{1,120})\]/g)) if (c[1]!.split(',').some((p) => isRequestValue(p, names))) return true;
    return false;
  };
  const sites: number[] = [];
  for (const m of src.matchAll(/\.(?:update|upsert|updateOne|updateMany|findOneAndUpdate|findByIdAndUpdate)\s*\(|\.rpc\s*\(|\bUPDATE\b/gi)) sites.push(m.index!);
  for (const at of sites) {
    const region = src.slice(at, at + 700);
    const head = region.slice(0, 500);
    if (!(PRIV_PAYLOAD_RE.test(head) || PRIV_RPC_RE.test(region) || PRIV_SQL_RE.test(region))) continue;
    if (idFrom(region)) return { line: src.slice(0, at).split('\n').length };
  }
  return null;
}
