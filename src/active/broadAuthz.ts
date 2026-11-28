/**
 * Two token-based heuristics that need no declared policy (0.7):
 *
 *   function-level-authz  an admin-looking GET route answers a token that has no
 *                         admin role (CWE-285). Anonymous must be refused, so a
 *                         public route is never reported.
 *   unscoped-list         a GET collection returns records owned by the second
 *                         identity to the first one (CWE-639). Needs an owner-ish
 *                         field on the records; a public list without one is not
 *                         reported.
 *
 * Both only ever send GET requests, reuse the runner's transport (so scope,
 * consent, safety level and request budget are enforced there) and mask every
 * value they put in a proof.
 */
import { makeFinding } from '../utils/finding';
import { redact } from '../utils/redact';
import { absoluteUrl, buildProof } from '../dynamic/proof';
import { maskValue } from './accessControl';
import type { Finding } from '../types';
import type { HttpRequestSpec } from './types';
import type { ActiveObservation, ActiveResponse } from './runner';

/** What the active scan reports about each of these checks (for the coverage summary). */
export const BROAD_AUTHZ_CHECKS: ReadonlyArray<{ rule: 'function-level-authz' | 'unscoped-list'; summary: string; needs: string }> = [
  {
    rule: 'function-level-authz',
    summary: 'GET routes with an admin-ish segment (admin, internal, manage, staff, superuser, backoffice, dashboard/admin) answering a token without an admin role claim',
    needs: 'a token; untested when the token has an admin role, or the route is public (anonymous also gets data), or no admin-ish GET route was discovered',
  },
  {
    rule: 'unscoped-list',
    summary: 'GET collection routes returning records owned by the second identity (owner/userId/tenantId-like field) to the first',
    needs: 'two tokens (DEPLOYREADY_TOKEN and DEPLOYREADY_TOKEN_B) with a subject id claim; untested when the list has no owner-ish field or no collection route exists',
  },
];

export interface BroadCtx {
  token: string;
  baseUrl?: string;
  send: (req: HttpRequestSpec, token: string) => Promise<ActiveResponse>;
  sendAnonymous: (req: HttpRequestSpec) => Promise<ActiveResponse>;
  hasBudget: (n: number) => boolean;
  urlOf: (req: HttpRequestSpec, r: ActiveResponse) => string;
  observe: (o: ActiveObservation) => void;
  isPublic: (req: HttpRequestSpec) => boolean;
}

const is2xx = (s: number): boolean => s >= 200 && s < 300;
const isPlain = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

function parse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

// ---------------------------------------------------------------- admin routes

const ADMIN_SEGMENTS = new Set(['admin', 'internal', 'manage', 'staff', 'superuser', 'backoffice']);

/** True when the path has an admin-ish segment (or `dashboard/admin`). */
export function isAdminRoute(path: string): boolean {
  const segs = path.toLowerCase().split('?')[0]!.split('/').filter(Boolean);
  return segs.some((s, i) => ADMIN_SEGMENTS.has(s) || (s === 'dashboard' && segs[i + 1] === 'admin'));
}

const ROLE_CLAIMS = ['role', 'roles', 'scope', 'scopes', 'groups', 'permissions'];
const ADMIN_VALUE = /admin|superuser|super_user|root|owner|staff|manager/i;

export type RoleKnowledge = 'admin' | 'non-admin' | 'unknown';

/** What the token's claims say about the holder's role. Absent role claims are `unknown`. */
export function roleKnowledge(claims: Record<string, unknown> | null | undefined): RoleKnowledge {
  if (!claims) return 'unknown';
  let known = false;
  for (const k of ['is_admin', 'isAdmin', 'admin']) {
    if (typeof claims[k] === 'boolean') {
      if (claims[k] === true) return 'admin';
      known = true;
    }
  }
  for (const k of ROLE_CLAIMS) {
    const v = claims[k];
    if (v === undefined || v === null) continue;
    const values = (Array.isArray(v) ? v : typeof v === 'string' ? v.split(/[\s,]+/) : [v]).map(String).filter(Boolean);
    if (values.length === 0) continue;
    known = true;
    if (values.some((x) => ADMIN_VALUE.test(x))) return 'admin';
  }
  return known ? 'non-admin' : 'unknown';
}

const HARMLESS = new Set(['error', 'errors', 'message', 'msg', 'status', 'code', 'ok', 'success', 'detail', 'reason']);

/** Does the body carry real data (not an error envelope, an empty list or a short page)? */
export function hasData(text: string): boolean {
  const body = (text ?? '').trim();
  const j = parse(body);
  if (j === undefined) return body.length >= 200 && !body.startsWith('<');
  if (Array.isArray(j)) return j.length > 0;
  if (isPlain(j)) {
    return Object.entries(j).some(([k, v]) => {
      if (HARMLESS.has(k.toLowerCase()) || v === null || v === '' || v === false) return false;
      if (Array.isArray(v)) return v.length > 0;
      if (isPlain(v)) return Object.keys(v).length > 0;
      return true;
    });
  }
  return false;
}

/** Mask every leaf of a JSON body (keys stay), keep at most `max` array items. */
export function maskJson(text: string, max = 2): string {
  const walk = (v: unknown, depth: number): unknown => {
    if (typeof v === 'string') return maskValue(v);
    if (typeof v === 'number') return maskValue(String(v), 'number');
    if (typeof v === 'boolean' || v === null) return v;
    if (Array.isArray(v)) return v.slice(0, max).map((x) => walk(x, depth + 1)).concat(v.length > max ? [`… ${v.length - max} more`] : []);
    if (isPlain(v)) return depth > 4 ? '…' : Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x, depth + 1)]));
    return '…';
  };
  const j = parse(text);
  return j === undefined ? redact(`<non-JSON body, ${text.length} chars>`) : JSON.stringify(walk(j, 0));
}

function same(a: string, b: string): boolean {
  const ja = parse(a);
  const jb = parse(b);
  return ja !== undefined && jb !== undefined ? JSON.stringify(ja) === JSON.stringify(jb) : a.trim() === b.trim();
}

export async function checkAdminRoute(
  ctx: BroadCtx,
  req: HttpRequestSpec,
  baseline: ActiveResponse,
  claims: Record<string, unknown> | null,
): Promise<Finding | null> {
  const note = (status: 'tested' | 'untested', reason: string): void =>
    ctx.observe({ kind: 'check', check: 'function-level-authz', endpoint: req.path, status, reason });
  if (req.method.toUpperCase() !== 'GET' || !isAdminRoute(req.path)) return null;
  const role = roleKnowledge(claims);
  if (role === 'admin') {
    note('untested', 'the token has an admin role, so a 2xx is expected');
    return null;
  }
  if (baseline.status === 401 || baseline.status === 403) {
    // The non-admin identity is refused: the check ran and the route is protected.
    note('tested', `the non-admin token is refused (HTTP ${baseline.status})`);
    return null;
  }
  if (!is2xx(baseline.status) || !hasData(baseline.bodyText)) {
    note('untested', `the route answered HTTP ${baseline.status} with no record data`);
    return null;
  }
  if (ctx.isPublic(req)) {
    note('untested', 'declared public');
    return null;
  }
  if (!ctx.hasBudget(1)) {
    note('untested', 'request budget used up before the anonymous control');
    return null;
  }
  const anon = await ctx.sendAnonymous(req);
  const denied = anon.status === 401 || anon.status === 403 || (anon.status >= 300 && anon.status < 400) || (is2xx(anon.status) && !same(anon.bodyText, baseline.bodyText) && !hasData(anon.bodyText));
  if (!denied) {
    note('tested', `anonymous requests get HTTP ${anon.status}${is2xx(anon.status) ? ' with data' : ''}: the route is not access-controlled at all, not a role problem`);
    return null;
  }
  note('tested', `non-admin token got HTTP ${baseline.status} with data; anonymous got HTTP ${anon.status}`);
  const j = parse(baseline.bodyText);
  const records = Array.isArray(j) ? j.length : undefined;
  const confirmed = role === 'non-admin';
  const how = confirmed
    ? 'the token carries a non-admin role claim'
    : 'the token has no role claim, so its holder may legitimately be an admin: confirm this user should see it';
  return makeFinding({
    rule: 'function-level-authz',
    title: confirmed ? 'Admin route reachable by a non-admin user' : 'Admin route answered a token without an admin role claim',
    severity: confirmed ? 'critical' : 'warning',
    category: 'security',
    source: 'dynamic',
    endpoint: req.path,
    owasp: 'A01:2025',
    cwe: 'CWE-285',
    description: `GET ${req.path} returned ${records !== undefined ? `${records} record(s)` : 'data'} (HTTP ${baseline.status}) to a normal user's token, while a request without a token got HTTP ${anon.status}; ${how}. Any signed-in user can read what only administrators should see.`,
    recommendation: 'Check the caller\'s role on the server for every admin route (a middleware on the whole /admin router, not only a hidden menu), and answer 403 to non-admins.',
    proof: buildProof({
      request: { method: 'GET', url: ctx.urlOf(req, baseline), auth: '$TOKEN' },
      status: baseline.status,
      response: maskJson(baseline.bodyText),
      control: `Same request without credentials: HTTP ${anon.status}. Role of $TOKEN: ${role === 'non-admin' ? 'non-admin claim' : 'no role claim'}. Values are masked.`,
    }),
  });
}

// ------------------------------------------------------------------ list scope

const OWNER_KEYS = new Set(['owner', 'ownerid', 'userid', 'createdby', 'author', 'authorid', 'tenantid', 'orgid']);
const normKey = (k: string): string => k.toLowerCase().replace(/[_-]/g, '');
const SUBJECT_CLAIMS = ['sub', 'id', 'userId', 'user_id', 'uid'];
const WRAPPERS = ['data', 'items', 'results', 'records', 'rows'];

function subjectOf(claims: Record<string, unknown> | null): string | undefined {
  for (const k of SUBJECT_CLAIMS) {
    const v = claims?.[k];
    if (typeof v === 'string' || typeof v === 'number') return String(v);
  }
  return undefined;
}

function recordsOf(text: string): Record<string, unknown>[] | null {
  const j = parse(text);
  let list: unknown = j;
  if (isPlain(j)) list = WRAPPERS.map((w) => j[w]).find(Array.isArray);
  if (!Array.isArray(list)) return null;
  const recs = list.filter(isPlain);
  return recs.length > 0 && recs.length === list.length ? recs : null;
}

function ownerOf(rec: Record<string, unknown>): { key: string; value: string } | null {
  for (const [k, v] of Object.entries(rec)) {
    if (!OWNER_KEYS.has(normKey(k))) continue;
    const val = isPlain(v) ? v.id : v;
    if (typeof val === 'string' || typeof val === 'number') return { key: k, value: String(val) };
  }
  return null;
}

export async function checkUnscopedList(
  ctx: BroadCtx,
  req: HttpRequestSpec,
  baseline: ActiveResponse,
  claimsA: Record<string, unknown> | null,
  tokenB: string | undefined,
  claimsB: Record<string, unknown> | null,
): Promise<Finding | null> {
  const note = (status: 'tested' | 'untested', reason: string): void =>
    ctx.observe({ kind: 'check', check: 'unscoped-list', endpoint: req.path, status, reason });
  if (req.method.toUpperCase() !== 'GET' || (req.pathParams?.length ?? 0) > 0) return null;
  const mine = recordsOf(baseline.bodyText);
  if (!mine) return null;
  const subA = subjectOf(claimsA);
  const subB = subjectOf(claimsB);
  if (!tokenB || !subB) {
    note('untested', 'needs a second token with a sub/id claim (DEPLOYREADY_TOKEN_B)');
    return null;
  }
  if (subA === subB) {
    note('untested', 'both tokens have the same subject');
    return null;
  }
  const owners = mine.map(ownerOf);
  if (!owners.some((o) => o)) {
    note('untested', 'the records have no owner-ish field (owner, userId, createdBy, author, tenantId, orgId), so ownership cannot be told');
    return null;
  }
  const foreign = mine.filter((_, i) => owners[i]?.value === subB);
  if (foreign.length === 0 || new Set(owners.map((o) => o?.value)).size < 2) {
    note('tested', 'no record owned by the second identity came back');
    return null;
  }
  if (ctx.isPublic(req) || !ctx.hasBudget(2)) {
    note('untested', ctx.isPublic(req) ? 'declared public' : 'request budget used up');
    return null;
  }
  const theirs = await ctx.send(req, tokenB);
  const theirRecs = is2xx(theirs.status) ? recordsOf(theirs.bodyText) : null;
  const key = (r: Record<string, unknown>): string => JSON.stringify(r);
  const theirKeys = new Set((theirRecs ?? []).map(key));
  const shared = foreign.filter((r) => theirKeys.has(key(r)));
  if (shared.length === 0) {
    note('tested', 'the records of the second identity are not what that identity itself receives');
    return null;
  }
  const anon = await ctx.sendAnonymous(req);
  if (is2xx(anon.status) && recordsOf(anon.bodyText)?.some((r) => theirKeys.has(key(r)))) {
    note('tested', 'anonymous requests get the same list: it is public');
    return null;
  }
  note('tested', `${shared.length} record(s) owned by the second identity came back to the first`);
  const field = ownerOf(shared[0]!)!.key;
  return makeFinding({
    rule: 'unscoped-list',
    title: 'List endpoint returns other users\' records',
    severity: 'critical',
    category: 'security',
    source: 'dynamic',
    endpoint: req.path,
    owasp: 'A01:2025',
    cwe: 'CWE-639',
    evidence: redact(`${shared.length} record(s) with ${field} = ${maskValue(subB, /^\d+$/.test(subB) ? 'number' : 'string')}`),
    description: `GET ${req.path} as the first test user returned ${shared.length} record(s) whose "${field}" field belongs to the second test user (the same records that user receives), out of ${mine.length} record(s) in total. The list is not filtered by the signed-in user, so any user can read everyone's records.`,
    recommendation: 'Filter the query by the authenticated user (or tenant) taken from the verified session, for example WHERE owner_id = :currentUser, never return the whole table.',
    proof: buildProof({
      request: { method: 'GET', url: absoluteUrl(ctx.baseUrl, req.path), auth: '$TOKEN' },
      status: baseline.status,
      response: maskJson(JSON.stringify(shared)),
      control: `The response for $TOKEN includes ${shared.length} record(s) owned by the $TOKEN_B identity (field "${field}"); $TOKEN_B gets the same records (HTTP ${theirs.status}); without credentials HTTP ${anon.status}. Values are masked.`,
    }),
  });
}
