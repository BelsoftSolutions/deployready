/**
 * Live, read-only Supabase checks against a project whose ownership the guard
 * has already established. Proves exposure without dumping data:
 *   - row visibility is measured with HEAD + `Prefer: count=exact` + limit=1,
 *     so no row content is ever transferred; evidence is a count plus at most a
 *     few column names taken from the schema (never from rows);
 *   - RPC exposure is read from the anon role's PostgREST OpenAPI document
 *     (functions anon may EXECUTE); no function is invoked;
 *   - storage: bucket metadata plus an anon `list` of at most 1 object (names
 *     are not reported);
 *   - auth: the public /auth/v1/settings document.
 * Optional two-user cross-read (opt-in, test accounts only) uses the same
 * HEAD/count technique; to follow one foreign key (chat_logs -> chatbots) user
 * B reads the key column of its OWN parent rows (as B, at most 50 keys, never
 * reported). No writes are performed.
 */
import { makeFinding } from '../utils/finding';
import { redact } from '../utils/redact';
import { BudgetExceededError, type SupabaseHttp } from './http';
import { decodeJwt } from '../active/jwt';
import type { Finding } from '../types';

export interface TestUser {
  email: string;
  password: string;
}

export interface LiveContext {
  http: SupabaseHttp;
  anonKey: string;
  serviceKey?: string;
  /** Table names to fall back on when no OpenAPI document is readable (e.g. from migrations). */
  fallbackTables?: string[];
  /** Max tables to probe (default 50). */
  maxTables?: number;
  /** Opt-in two-user cross-read test. */
  crossUser?: { a: TestUser; b: TestUser };
  /** Owner columns / per-table owners / public tables for the two-user test (from .deployready.json). */
  ownerConfig?: OwnerConfig;
}

export interface OwnerConfig {
  ownerColumns?: string[];
  tableOwners?: Record<string, string>;
  publicTables?: string[];
}

/** What the two-user test really covered. "passed" is only possible when every candidate table was tested. */
/** One-word state of the two-user test: only "passed" when every candidate table was tested clean. */
export function crossUserState(o: CrossUserOutcome | undefined): 'passed' | 'failed' | 'untested' {
  if (!o || o.notRun) return 'untested';
  if (o.leaked.length) return 'failed';
  return o.tested.length > 0 && o.skipped.length === 0 ? 'passed' : 'untested';
}

export interface CrossUserOutcome {
  /** Tables where user B's rows were visible to B and A's view was checked. */
  tested: string[];
  /** Tables that leaked. */
  leaked: string[];
  /** Tables that could not be tested, and why. */
  skipped: { table: string; reason: string }[];
  /** Tables excluded by configuration (tableOwners "none" or publicTables). */
  excluded: string[];
  /** Set when the whole test could not run (sign-in failed, same account, ...). */
  notRun?: string;
}

export interface LiveResult {
  findings: Finding[];
  /** Plain progress / could-not-check lines for the user (no secrets). */
  notes: string[];
  tablesChecked: number;
  /** Present when the two-user test was requested. */
  crossUser?: CrossUserOutcome;
}

interface Schema {
  tables: string[];
  rpc: string[];
  /** table -> column names */
  columns: Record<string, string[]>;
  /** table -> column -> referenced table/column (PostgREST marks foreign keys in column descriptions) */
  fks?: Record<string, Record<string, { table: string; column: string }>>;
}

const OWNER_COLUMNS = ['user_id', 'owner_id', 'owner', 'created_by', 'author_id', 'profile_id', 'account_id', 'uid'];
const SELF_ID_TABLES = new Set(['profiles', 'users', 'accounts', 'user_profiles']);
const MAX_RPC = 20;
const MAX_BUCKETS = 20;

function isJwt(key: string): boolean {
  return decodeJwt(key) !== null;
}

/** Headers for a project key (anon / service). New-format keys go in `apikey` only. */
export function keyHeaders(key: string): Record<string, string> {
  return isJwt(key) ? { apikey: key, Authorization: `Bearer ${key}` } : { apikey: key };
}

function userHeaders(anonKey: string, userJwt: string): Record<string, string> {
  return { apikey: anonKey, Authorization: `Bearer ${userJwt}` };
}

/** Parse the total from a PostgREST Content-Range header ("0-0/42", "*\/0"). */
export function parseCount(contentRange: string | undefined): number | undefined {
  if (!contentRange) return undefined;
  const m = /\/(\d+)\s*$/.exec(contentRange);
  return m ? Number(m[1]) : undefined;
}

/** Tables, RPC functions and column names from a PostgREST OpenAPI (Swagger 2) document. */
export function parseOpenApi(bodyText: string): Schema | undefined {
  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(bodyText) as Record<string, unknown>;
  } catch {
    return undefined;
  }
  const paths = doc.paths;
  if (!paths || typeof paths !== 'object') return undefined;
  const tables: string[] = [];
  const rpc: string[] = [];
  for (const p of Object.keys(paths)) {
    if (p === '/') continue;
    if (p.startsWith('/rpc/')) rpc.push(p.slice(5));
    else if (/^\/[^/]+$/.test(p)) tables.push(p.slice(1));
  }
  const columns: Record<string, string[]> = {};
  const fks: Record<string, Record<string, { table: string; column: string }>> = {};
  const defs = doc.definitions;
  if (defs && typeof defs === 'object') {
    for (const [name, def] of Object.entries(defs as Record<string, unknown>)) {
      const props = (def as { properties?: unknown })?.properties;
      if (props && typeof props === 'object') {
        columns[name] = Object.keys(props as object);
        for (const [col, pdef] of Object.entries(props as Record<string, unknown>)) {
          const desc = (pdef as { description?: unknown })?.description;
          const m = typeof desc === 'string' ? /<fk table='([^']+)' column='([^']+)'\/>/.exec(desc) : null;
          if (m) (fks[name] ??= {})[col] = { table: m[1]!, column: m[2]! };
        }
      }
    }
  }
  return { tables, rpc, columns, ...(Object.keys(fks).length ? { fks } : {}) };
}

/** Reproducible curl; keys appear only as ${ENV_VAR} placeholders (which redact leaves readable). */
function curl(method: string, url: string, headers: string[], extra = ''): string {
  const flag = method === 'HEAD' ? '-I' : `-X ${method}`;
  const parts = [`curl ${flag} '${url}'`, ...headers.map((h) => `-H "${h}"`)];
  if (extra) parts.push(extra);
  return redact(parts.join(' '));
}

const ANON_H = 'apikey: ${SUPABASE_ANON_KEY}';

function columnHint(cols: string[] | undefined): string {
  if (!cols || cols.length === 0) return '';
  const shown = cols.slice(0, 10).map((c) => redact(c));
  return ` Columns: ${shown.join(', ')}${cols.length > shown.length ? `, … (+${cols.length - shown.length})` : ''}.`;
}

export async function runLiveChecks(ctx: LiveContext): Promise<LiveResult> {
  const findings: Finding[] = [];
  const notes: string[] = [];
  const { http, anonKey } = ctx;
  const base = http.origin;
  let tablesChecked = 0;
  let crossUser: CrossUserOutcome | undefined;

  try {
    // ---- 1. Schema discovery ----
    const spec = async (key: string): Promise<Schema | undefined> => {
      const res = await http.request({
        method: 'GET',
        path: '/rest/v1/',
        headers: { ...keyHeaders(key), Accept: 'application/openapi+json' },
      });
      return res.status === 200 ? parseOpenApi(res.bodyText) : undefined;
    };
    const serviceSchema = ctx.serviceKey ? await spec(ctx.serviceKey) : undefined;
    const anonSchema = await spec(anonKey);
    let tables = serviceSchema?.tables ?? anonSchema?.tables ?? [];
    if (tables.length === 0 && ctx.fallbackTables?.length) {
      tables = ctx.fallbackTables;
      notes.push(`No readable OpenAPI schema; checking ${tables.length} table(s) found in local SQL migrations.`);
    }
    const columns = { ...(anonSchema?.columns ?? {}), ...(serviceSchema?.columns ?? {}) };
    const fks = { ...(anonSchema?.fks ?? {}), ...(serviceSchema?.fks ?? {}) };
    const max = ctx.maxTables ?? 50;
    if (tables.length > max) {
      notes.push(`Checking the first ${max} of ${tables.length} tables (cap).`);
      tables = tables.slice(0, max);
    }

    const count = async (table: string, headers: Record<string, string>, filter?: Record<string, string>) => {
      const res = await http.request({
        method: 'HEAD',
        path: `/rest/v1/${encodeURIComponent(table)}`,
        query: { select: '*', limit: 1, ...(filter ?? {}) },
        headers: { ...headers, Prefer: 'count=exact' },
      });
      const ok = res.status === 200 || res.status === 206;
      return { status: res.status, count: ok ? parseCount(res.headers['content-range']) : undefined };
    };

    // ---- 2. Anon read per table ----
    for (const table of tables) {
      tablesChecked++;
      const anon = await count(table, keyHeaders(anonKey));
      if (!anon.count) continue; // denied, empty, or filtered to nothing by RLS
      const total = ctx.serviceKey ? (await count(table, keyHeaders(ctx.serviceKey))).count : undefined;
      const url = http.buildUrl(`/rest/v1/${encodeURIComponent(table)}`, { select: '*', limit: 1 });
      const of = total !== undefined ? ` of ${total}` : '';
      findings.push(
        makeFinding({
          rule: 'supabase-anon-read',
          title: `Supabase table "${redact(table)}" is readable with the public anon key`,
          severity: 'critical',
          category: 'security',
          source: 'dynamic',
          endpoint: `${base}/rest/v1/${table}`,
          owasp: 'A01:2025',
          cwe: 'CWE-284',
          evidence: `anon can read ${anon.count}${of} rows`,
          description: `Anyone with the anon key (it ships in your frontend) can read ${anon.count}${of} row(s) of "${redact(table)}".${columnHint(columns[table])} Row contents were not fetched.`,
          recommendation: `Enable RLS on "${table}" (ALTER TABLE public."${table}" ENABLE ROW LEVEL SECURITY;) and add policies that scope reads to the owner, e.g. USING (auth.uid() = user_id). If the table must be public, expose only the columns you intend via a view.`,
          proof: {
            request: curl('HEAD', url, [ANON_H, 'Prefer: count=exact']),
            status: anon.status,
            response: `Content-Range: 0-0/${anon.count}`,
            control: total !== undefined ? `Same request with the service_role key: ${total} row(s) in total.` : undefined,
          },
        }),
      );
    }

    // ---- 3. RPC functions anon may execute (from anon's own OpenAPI view; nothing invoked) ----
    if (anonSchema) {
      const fns = anonSchema.rpc.slice(0, MAX_RPC);
      for (const fn of fns) {
        findings.push(
          makeFinding({
            rule: 'supabase-rpc-anon-executable',
            title: `RPC function "${redact(fn)}" is callable with the anon key`,
            severity: 'warning',
            category: 'security',
            source: 'dynamic',
            endpoint: `${base}/rest/v1/rpc/${fn}`,
            owasp: 'A01:2025',
            cwe: 'CWE-285',
            evidence: 'listed in the anon role\'s PostgREST OpenAPI schema',
            description: `The anon role has EXECUTE on "${redact(fn)}", so any visitor can call POST /rest/v1/rpc/${redact(fn)}. If it is SECURITY DEFINER or touches other users' data without checking auth.uid(), it bypasses RLS. (The function was not invoked.)`,
            recommendation: `If anon should not call it: REVOKE EXECUTE ON FUNCTION public."${fn}" FROM anon, public; Otherwise make sure it is SECURITY INVOKER or checks auth.uid() itself.`,
          }),
        );
      }
      if (anonSchema.rpc.length > fns.length) notes.push(`${anonSchema.rpc.length - fns.length} more anon-callable RPC function(s) not listed (cap).`);
    } else {
      notes.push('Anon OpenAPI schema not readable: could not determine which RPC functions anon can call.');
    }

    // ---- 4. Storage buckets ----
    const bucketKey = ctx.serviceKey ?? anonKey;
    const bres = await http.request({ method: 'GET', path: '/storage/v1/bucket', headers: keyHeaders(bucketKey) });
    let buckets: { id: string; public?: boolean }[] = [];
    if (bres.status === 200) {
      try {
        const parsed = JSON.parse(bres.bodyText) as unknown;
        if (Array.isArray(parsed)) {
          buckets = parsed
            .filter((b) => b && typeof (b as { id?: unknown }).id === 'string')
            .map((b) => ({ id: (b as { id: string }).id, public: (b as { public?: boolean }).public === true }));
        }
      } catch {
        /* not JSON */
      }
    } else {
      notes.push(`Storage bucket list not readable (HTTP ${bres.status}).`);
    }
    for (const b of buckets.slice(0, MAX_BUCKETS)) {
      if (b.public) {
        findings.push(
          makeFinding({
            rule: 'supabase-storage-public-bucket',
            title: `Storage bucket "${redact(b.id)}" is public`,
            severity: 'warning',
            category: 'security',
            source: 'dynamic',
            endpoint: `${base}/storage/v1/bucket/${b.id}`,
            owasp: 'A01:2025',
            cwe: 'CWE-284',
            evidence: 'bucket.public = true',
            description: `Every object in "${redact(b.id)}" can be downloaded by anyone who has (or guesses) its URL, without auth.`,
            recommendation: 'Keep only truly public assets here. For user files make the bucket private and serve signed URLs (createSignedUrl).',
          }),
        );
      }
      const lres = await http.request({
        method: 'POST',
        path: `/storage/v1/object/list/${encodeURIComponent(b.id)}`,
        headers: keyHeaders(anonKey),
        body: { prefix: '', limit: 1, offset: 0 },
      });
      let listed = 0;
      if (lres.status === 200) {
        try {
          const arr = JSON.parse(lres.bodyText) as unknown;
          listed = Array.isArray(arr) ? arr.length : 0;
        } catch {
          listed = 0;
        }
      }
      if (listed > 0) {
        const url = http.buildUrl(`/storage/v1/object/list/${encodeURIComponent(b.id)}`);
        findings.push(
          makeFinding({
            rule: 'supabase-storage-anon-list',
            title: `Anon can list files in storage bucket "${redact(b.id)}"`,
            severity: 'critical',
            category: 'security',
            source: 'dynamic',
            endpoint: `${base}/storage/v1/object/list/${b.id}`,
            owasp: 'A01:2025',
            cwe: 'CWE-284',
            evidence: 'anon list returned at least 1 object (names not shown)',
            description: `With only the public anon key, anyone can enumerate the files in "${redact(b.id)}"${b.public ? ' and, since the bucket is public, download them' : ''}.`,
            recommendation: 'Remove or narrow the SELECT policy on storage.objects for this bucket (e.g. restrict to auth.uid() = owner, or to a per-user folder).',
            proof: {
              request: curl('POST', url, [ANON_H, 'Content-Type: application/json'], `--data '{"prefix":"","limit":1}'`),
              status: lres.status,
              response: '[1 object] (name withheld)',
            },
          }),
        );
      }
    }

    // ---- 5. Auth settings (public endpoint) ----
    const ares = await http.request({ method: 'GET', path: '/auth/v1/settings', headers: { apikey: anonKey } });
    if (ares.status === 200) {
      try {
        const s = JSON.parse(ares.bodyText) as Record<string, unknown>;
        if (s.disable_signup === false) {
          findings.push(
            makeFinding({
              rule: 'supabase-open-signups',
              title: 'Supabase Auth allows open sign-ups',
              severity: 'info',
              category: 'config',
              source: 'dynamic',
              endpoint: `${base}/auth/v1/settings`,
              evidence: 'disable_signup = false',
              description: 'Anyone can create an account. Every RLS policy written for "authenticated" users therefore applies to strangers too.',
              recommendation: 'If the app is invite-only, disable sign-ups (Authentication → Providers). Otherwise make sure "authenticated" policies still scope rows to auth.uid().',
            }),
          );
        }
        if (s.mailer_autoconfirm === true) {
          findings.push(
            makeFinding({
              rule: 'supabase-email-confirm-off',
              title: 'Supabase Auth does not require email confirmation',
              severity: 'info',
              category: 'config',
              source: 'dynamic',
              endpoint: `${base}/auth/v1/settings#mailer_autoconfirm`,
              evidence: 'mailer_autoconfirm = true',
              description: 'Accounts are usable immediately with any email address, including addresses the person does not own.',
              recommendation: 'Enable "Confirm email" (Authentication → Providers → Email) unless you verify addresses another way.',
            }),
          );
        }
      } catch {
        notes.push('Auth settings were not JSON; skipped.');
      }
    } else {
      notes.push(`Auth settings not readable (HTTP ${ares.status}).`);
    }

    // ---- 6. Two-user cross-read (opt-in) ----
    if (ctx.crossUser) {
      crossUser = { tested: [], leaked: [], skipped: [], excluded: [] };
      const r = await crossUserRead(ctx, tables, columns, fks, count, crossUser);
      findings.push(...r.findings);
      notes.push(...r.notes);
    }
  } catch (err) {
    if (err instanceof BudgetExceededError) notes.push(err.message);
    else notes.push(`Live Supabase checks stopped: ${redact((err as Error).message)}`);
  }

  if (crossUser && crossUser.tested.length === 0 && !crossUser.notRun && crossUser.skipped.length === 0 && crossUser.excluded.length === 0) {
    crossUser.notRun = 'the live checks stopped before the two-user test ran';
  }
  return { findings, notes, tablesChecked, ...(crossUser ? { crossUser } : {}) };
}

type CountFn = (
  table: string,
  headers: Record<string, string>,
  filter?: Record<string, string>,
) => Promise<{ status: number; count?: number }>;


async function signIn(http: SupabaseHttp, anonKey: string, user: TestUser): Promise<{ jwt: string; id: string } | undefined> {
  const res = await http.request({
    method: 'POST',
    path: '/auth/v1/token',
    query: { grant_type: 'password' },
    headers: { apikey: anonKey },
    body: { email: user.email, password: user.password },
  });
  if (res.status !== 200) return undefined;
  try {
    const j = JSON.parse(res.bodyText) as { access_token?: string; user?: { id?: string } };
    if (typeof j.access_token === 'string' && typeof j.user?.id === 'string') return { jwt: j.access_token, id: j.user.id };
  } catch {
    /* fallthrough */
  }
  return undefined;
}

/** Column names that often hold the owner's auth user id beyond the built-in list (user_auth_id, auth_id, creator_id, …). */
const OWNER_COLUMN_RE = /^(?:(?:auth_)?(?:user|owner|author|creator|account|member)_?(?:auth_)?(?:id|uid|uuid)|auth_?(?:user_?)?(?:id|uid)|uid)$/i;

export type OwnerPath =
  | { kind: 'column'; column: string }
  | { kind: 'fk'; column: string; parent: string; parentColumn: string; ownerColumn: string }
  | { kind: 'excluded'; reason: string }
  | { kind: 'none'; reason: string };

function directOwner(table: string, cols: string[] | undefined, cfg: OwnerConfig): string | undefined {
  if (!cols) return undefined;
  const configured = cfg.ownerColumns ?? [];
  const hit = [...configured, ...OWNER_COLUMNS].find((c) => cols.includes(c));
  if (hit) return hit;
  const pattern = cols.find((c) => OWNER_COLUMN_RE.test(c));
  if (pattern) return pattern;
  if (SELF_ID_TABLES.has(table) && cols.includes('id')) return 'id';
  return undefined;
}

/** The built-in direct owner column of a table (kept for callers of 0.8.1). */
export function ownerColumn(table: string, cols: string[] | undefined, cfg: OwnerConfig = {}): string | undefined {
  return directOwner(table, cols, cfg);
}

const FK_SPEC = /^([A-Za-z_][\w$]*)\s*->\s*([A-Za-z_][\w$]*)\.([A-Za-z_][\w$]*)$/;

/**
 * How a table's rows tie to a user: a configured owner, a direct owner column,
 * or one foreign-key hop to a table that has one (chat_logs.chatbot_id ->
 * chatbots.user_auth_id). Never guesses beyond one hop.
 */
export function resolveOwnerPath(
  table: string,
  columns: Record<string, string[]>,
  fks: Record<string, Record<string, { table: string; column: string }>>,
  cfg: OwnerConfig = {},
): OwnerPath {
  const declared = cfg.tableOwners?.[table];
  if (declared !== undefined) {
    if (/^none$/i.test(declared)) return { kind: 'excluded', reason: 'declared not user-owned (tableOwners: "none")' };
    const fk = FK_SPEC.exec(declared);
    if (fk) return { kind: 'fk', column: fk[1]!, parent: fk[2]!, parentColumn: fks[table]?.[fk[1]!]?.column ?? 'id', ownerColumn: fk[3]! };
    if (/^[A-Za-z_][\w$]*$/.test(declared)) return { kind: 'column', column: declared };
    return { kind: 'none', reason: `tableOwners entry "${redact(declared)}" is not "column" or "fk_column -> table.owner_column"` };
  }
  if ((cfg.publicTables ?? []).some((t) => t === table || t.endsWith(`.${table}`))) return { kind: 'excluded', reason: 'declared public (publicTables)' };
  const direct = directOwner(table, columns[table], cfg);
  if (direct) return { kind: 'column', column: direct };
  for (const [col, ref] of Object.entries(fks[table] ?? {})) {
    if (ref.table === table) continue;
    const parentOwner = cfg.tableOwners?.[ref.table];
    const owner = parentOwner && /^[A-Za-z_][\w$]*$/.test(parentOwner) && !/^none$/i.test(parentOwner) ? parentOwner : directOwner(ref.table, columns[ref.table], cfg);
    if (owner) return { kind: 'fk', column: col, parent: ref.table, parentColumn: ref.column, ownerColumn: owner };
  }
  if (!columns[table]) return { kind: 'none', reason: 'its columns are not in the readable schema' };
  return { kind: 'none', reason: 'no owner column recognised (set supabase.ownerColumns or supabase.tableOwners in .deployready.json)' };
}

const MAX_PARENT_KEYS = 50;

/** PostgREST `in.(...)` value: quote anything that is not a plain token. */
function pgrstValue(v: string): string {
  return /^[A-Za-z0-9_.:-]+$/.test(v) ? v : `"${v.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;
}

/** Keys of user B's own parent rows (read as B, at most 50, key column only). undefined = could not read. */
async function ownParentKeys(ctx: LiveContext, path: Extract<OwnerPath, { kind: 'fk' }>, b: { jwt: string; id: string }): Promise<string[] | undefined> {
  const res = await ctx.http.request({
    method: 'GET',
    path: `/rest/v1/${encodeURIComponent(path.parent)}`,
    query: { select: path.parentColumn, [path.ownerColumn]: `eq.${b.id}`, limit: MAX_PARENT_KEYS },
    headers: userHeaders(ctx.anonKey, b.jwt),
  });
  if (res.status !== 200) return undefined;
  try {
    const rows = JSON.parse(res.bodyText) as unknown;
    if (!Array.isArray(rows)) return undefined;
    return rows
      .map((r) => (r && typeof r === 'object' ? (r as Record<string, unknown>)[path.parentColumn] : undefined))
      .filter((v): v is string | number => typeof v === 'string' || typeof v === 'number')
      .map(String);
  } catch {
    return undefined;
  }
}

async function crossUserRead(
  ctx: LiveContext,
  tables: string[],
  columns: Record<string, string[]>,
  fks: Record<string, Record<string, { table: string; column: string }>>,
  count: CountFn,
  out: CrossUserOutcome,
): Promise<{ findings: Finding[]; notes: string[] }> {
  const findings: Finding[] = [];
  const notes: string[] = [];
  const { http, anonKey } = ctx;
  const cfg = ctx.ownerConfig ?? {};
  const a = await signIn(http, anonKey, ctx.crossUser!.a);
  const b = await signIn(http, anonKey, ctx.crossUser!.b);
  if (!a || !b) {
    out.notRun = `could not sign in test user ${!a ? 'A' : 'B'} with email/password`;
    notes.push(`Cross-user test NOT run (untested): ${out.notRun}.`);
    return { findings, notes };
  }
  if (a.id === b.id) {
    out.notRun = 'test users A and B are the same account';
    notes.push(`Cross-user test NOT run (untested): ${out.notRun}.`);
    return { findings, notes };
  }
  for (const table of tables) {
    const path = resolveOwnerPath(table, columns, fks, cfg);
    if (path.kind === 'excluded') {
      out.excluded.push(table);
      continue;
    }
    if (path.kind === 'none') {
      out.skipped.push({ table, reason: path.reason });
      continue;
    }
    // Filter for "rows owned by B": a direct column, or one foreign-key hop. For the hop, user B
    // reads the keys of its OWN parent rows (as B, keys only, never reported), and both users then
    // count the child rows that point at them: HEAD + count, no child row content is transferred.
    // (An embedded inner join would hide the leak: A cannot see B's parent row, so the join drops it.)
    let filter: Record<string, string>;
    if (path.kind === 'column') filter = { [path.column]: `eq.${b.id}` };
    else {
      const keys = await ownParentKeys(ctx, path, b);
      if (keys === undefined) {
        out.skipped.push({ table, reason: `user B's own ${path.parent} rows could not be read to follow ${path.column} (check tableOwners)` });
        continue;
      }
      if (keys.length === 0) {
        out.skipped.push({ table, reason: `user B owns no ${path.parent} rows (${path.parent}.${path.ownerColumn} = B); seed one so the test has something to look for` });
        continue;
      }
      filter = { [path.column]: `in.(${keys.map(pgrstValue).join(',')})` };
    }
    const via = path.kind === 'column' ? `${path.column} = B` : `${path.column} -> ${path.parent}.${path.ownerColumn} = B`;
    const control = await count(table, userHeaders(anonKey, b.jwt), filter);
    if (control.count === undefined) {
      out.skipped.push({ table, reason: `user B's own rows could not be counted (HTTP ${control.status}${path.kind === 'fk' ? '; check the foreign key in tableOwners' : ''})` });
      continue;
    }
    if (control.count === 0) {
      out.skipped.push({ table, reason: `user B owns no rows here (${via}); seed one so the test has something to look for` });
      continue;
    }
    const leak = await count(table, userHeaders(anonKey, a.jwt), filter);
    out.tested.push(table);
    if (!leak.count) continue;
    out.leaked.push(table);
    const url = http.buildUrl(`/rest/v1/${encodeURIComponent(table)}`, { select: '*', limit: 1, ...filter });
    findings.push(
      makeFinding({
        rule: 'supabase-cross-user-read',
        title: `User A can read user B's rows in "${redact(table)}"`,
        severity: 'critical',
        category: 'security',
        source: 'dynamic',
        endpoint: `${http.origin}/rest/v1/${table}#cross-user`,
        owasp: 'A01:2025',
        cwe: 'CWE-639',
        evidence: `signed in as A: ${leak.count} row(s) where ${via}`,
        description: `Signed in as test user A, ${leak.count} row(s) of "${redact(table)}" owned by test user B (${via}) are visible. RLS does not scope reads to the owner. Row contents were not fetched.`,
        recommendation:
          path.kind === 'column'
            ? `Add/repair the SELECT policy on "${table}": USING (auth.uid() = ${path.column}). Check that no permissive policy such as USING (true) for "authenticated" remains.`
            : `Add/repair the SELECT policy on "${table}" so it only returns rows whose ${path.parent} row belongs to the caller, e.g. USING (EXISTS (SELECT 1 FROM ${path.parent} p WHERE p.${path.parentColumn} = ${path.column} AND p.${path.ownerColumn} = auth.uid())).`,
        proof: {
          request: curl('HEAD', url, [ANON_H, 'Prefer: count=exact'], '--oauth2-bearer "${USER_A_ACCESS_TOKEN}"'),
          status: leak.status,
          response: `Content-Range: 0-0/${leak.count}`,
          control: `Same request as user B (the owner): ${control.count} row(s).`,
        },
      }),
    );
  }
  const list = (xs: { table: string; reason: string }[]) => xs.slice(0, 50).map((x) => `${redact(x.table)} (${x.reason})`).join('; ') + (xs.length > 50 ? `; … +${xs.length - 50} more` : '');
  notes.push(
    `Cross-user test: ${out.tested.length} table(s) tested, ${out.leaked.length} leaked${out.excluded.length ? `, ${out.excluded.length} excluded by config` : ''}${out.skipped.length ? `, ${out.skipped.length} NOT tested (untested, not passed)` : ''}.`,
  );
  if (out.skipped.length) notes.push(`Cross-user NOT tested: ${list(out.skipped)}.`);
  return { findings, notes };
}
