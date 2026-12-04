/**
 * Row-Level Security analysis for SQL migrations (Postgres / Supabase).
 *
 * Pure, no I/O. The migrations are REPLAYED in order (`postgres/model.ts`) and only the final
 * state is judged, so a policy that was dropped, a table that was renamed or moved, or RLS that
 * was disabled and re-enabled is evaluated as it ends up — not as it once was.
 *
 * Per API-exposed table (schema `public` by default; see `exposedSchemas`):
 *  - `missing`    RLS never enabled (or the table was re-created / moved in without it)
 *  - `disabled`   an explicit DISABLE ROW LEVEL SECURITY is the final word on RLS
 *  - `no-policy`  RLS enabled but no policy (denies everything — safe, usually a bug)
 *  - `permissive` a permissive policy whose USING / WITH CHECK is TRUE for every row for anon or
 *                 for any signed-in user (`true`, `1 = 1`, `'a' = 'a'`, `auth.role() =
 *                 'authenticated'`, `auth.uid() is not null`, `x or true`, a subquery that
 *                 compares a column with itself, ...), not narrowed by a restrictive policy, on a
 *                 command the role holds a table privilege for.
 *
 * Severity follows data sensitivity (`postgres/sensitivity.ts`): an open read is critical on a
 * sensitive table, a warning ("review required") on an unknown one and not reported on a
 * public one; open writes are critical on sensitive tables and warnings elsewhere.
 *
 * `missing` stays gated as before: it only fires when the project is clearly Supabase or enables
 * RLS somewhere else, so plain Postgres projects are not nagged.
 */
import type { Role } from './postgres/expr';
import { replayMigrations, SNAPSHOT_FILE_RE, type DbModel, type PolicyCommand } from './postgres/model';
import { apiReachable, DEFAULT_EXPOSED, onlyNonApiRoles, openings, type Opening } from './postgres/access';
import { analyzeSupabaseObjects, type DeepIssue } from './postgres/deep';

export type { DeepIssue } from './postgres/deep';
import { classifyTable, tenantColumnsOf, words, type RlsProjectConfig, type Sensitivity } from './postgres/sensitivity';
import type { TableState } from './postgres/model';

export type { RlsProjectConfig } from './postgres/sensitivity';

export interface SqlFile {
  relPath: string;
  source: string;
}

export interface MissingRls {
  table: string;
  file: string;
  line: number;
}

export interface RlsOptions {
  /** The project is clearly Supabase / Postgres behind a public API. */
  supabase?: boolean;
  /** Project config: public / sensitive tables, tenant columns, exposed schemas. */
  config?: RlsProjectConfig;
  /** SQL comment text on or just above a line of a migration (`file`, 1-based `line`); lets the public-by-design signal read "-- public: anyone can browse". */
  commentsNear?: (file: string, line: number) => string;
}

export type RlsIssueKind = 'missing' | 'disabled' | 'no-policy' | 'permissive';
export type RlsSeverity = 'critical' | 'warning' | 'info';

export interface RlsIssue {
  kind: RlsIssueKind;
  /** Table name (unqualified, as it ends up after renames). */
  table: string;
  schema: string;
  file: string;
  line: number;
  severity: RlsSeverity;
  sensitivity: Sensitivity;
  sensitivityReason: string;
  /** True when the project enables RLS on at least one other table. */
  rlsUsedElsewhere: boolean;
  /** For `permissive`: the policy, the roles and commands it opens, and why. */
  policy?: string;
  command?: string;
  clause?: string;
  roles?: Role[];
  commands?: PolicyCommand[];
  /** True when only reads are open (the "is public read intended?" case). */
  readOnly?: boolean;
  /** True when only signed-in users (not anon) can read every row. */
  signedInOnly?: boolean;
  /** Why the table looks public by design (the severity was lowered one level; the finding stays visible). */
  publicByDesign?: string;
  /** `missing` only: the table is created by a schema dump / snapshot file that holds no RLS statements at all (RLS is configured elsewhere), so its RLS state is unknown. */
  dumpOnly?: boolean;
}

/** `-- ...` and block comments on the 3 lines up to and including `line`. */
function commentIndex(files: SqlFile[]): (file: string, line: number) => string {
  const byFile = new Map(files.map((f) => [f.relPath, f.source.split(/\r?\n/)]));
  return (file, line) => {
    const lines = byFile.get(file);
    if (!lines) return '';
    return lines
      .slice(Math.max(0, line - 4), line)
      .map((l) => /--(.*)$/.exec(l)?.[1] ?? /\/\*(.*?)(?:\*\/|$)/.exec(l)?.[1] ?? '')
      .join(' ');
  };
}

const DUMP_NAME_RE = /dump|snapshot|backup|\.bak\b|reference[\w-]*\.sql$|structure[\w-]*\.sql$|(?:^|[/_-])current[_-]?schema\.sql$/i;
/** What `pg_dump --schema-only` writes at the top of its output (and per object). */
const PG_DUMP_MARKER_RE = /PostgreSQL database dump|pg_catalog\.set_config\(\s*'search_path'|^SET statement_timeout\b|\bOWNER TO\b/im;
/** A schema dump / snapshot file: named like one, or written by pg_dump. A hand-written `schema.sql` is a real schema and stays judged as one. */
function looksLikeDump(f: SqlFile): boolean {
  return SNAPSHOT_FILE_RE.test(f.relPath.replace(/\\/g, '/')) && (DUMP_NAME_RE.test(f.relPath.replace(/\\/g, '/')) || PG_DUMP_MARKER_RE.test(f.source.slice(0, 20000)));
}

/**
 * A table that only a schema dump (`current-schema.sql`, `schema.sql`, `dump.sql`, `structure.sql`) creates, where that dump holds no
 * `ENABLE ROW LEVEL SECURITY` statement anywhere: pg_dump output of a database whose RLS was configured elsewhere (the dashboard, other migrations).
 * Its RLS state is unknown, not "never enabled", so the finding is a note.
 */
export function softenDumpIssues(files: SqlFile[], issues: RlsIssue[]): RlsIssue[] {
  const dumpHasRls = new Map<string, boolean>();
  for (const f of files) if (looksLikeDump(f)) dumpHasRls.set(f.relPath, /row\s+level\s+security/i.test(f.source));
  if (dumpHasRls.size === 0) return issues;
  return issues.map((i) => (i.kind === 'missing' && dumpHasRls.get(i.file) === false && i.severity !== 'info' ? { ...i, severity: 'info', dumpOnly: true } : i));
}

export function analyzeRls(files: SqlFile[], opts: RlsOptions = {}): RlsIssue[] {
  return softenDumpIssues(files, analyzeRlsModel(replayMigrations(files), { commentsNear: commentIndex(files), ...opts }));
}

export interface SqlAnalysis {
  model: DbModel;
  rls: RlsIssue[];
  /** Storage, functions, views, triggers, Realtime and grant issues (`postgres/deep.ts`). */
  objects: DeepIssue[];
  /** Set when the object checks crashed (the RLS results still stand). */
  objectsError?: string;
}

/** Replay once, then run the RLS checks and the Supabase object checks on the same final state. */
export function analyzeSql(files: SqlFile[], opts: RlsOptions = {}): SqlAnalysis {
  const model = replayMigrations(files);
  const rls = softenDumpIssues(files, analyzeRlsModel(model, { commentsNear: commentIndex(files), ...opts }));
  try {
    return { model, rls, objects: analyzeSupabaseObjects(model, { config: opts.config, supabase: opts.supabase }) };
  } catch (err) {
    return { model, rls, objects: [], objectsError: (err as Error).message || 'object checks failed' };
  }
}

/**
 * An INSERT-only open policy lets anyone add rows (spam, forged records under another user's id) but not read or
 * change existing ones: a warning. Unless inserting a row *grants* something: a role, a membership, credits, a plan.
 */
/** Append-only log / telemetry tables: an open write is noise, not a takeover. */
const LOG_TABLE_RE = /(?:^|_)(?:logs?|events?|metrics?|telemetry|analytics|pageviews?|page_views?|errors?|traces?|history)(?:_|$)/i;
const GRANTS_ACCESS_RE = /role|permission|admin|member|subscription|premium|entitle|credit|balance|wallet|plan|tier|grant|invit|session|token|key|auth|access/i;

/** Tables that hold what a user or a payment is: never public by design, whatever a policy is called. */
const NEVER_PUBLIC_WORDS = new Set([
  'order', 'payment', 'invoice', 'session', 'token', 'role', 'invite', 'invitation', 'code', 'message', 'credential', 'key',
  'audit', 'billing', 'subscription', 'wallet', 'payout', 'transaction', 'refund', 'secret', 'password', 'patient', 'medical', 'kyc',
]);
/** Catalogue / content tables: the data a site shows to every visitor. */
const CATALOGUE_WORDS = new Set([
  'category', 'country', 'company', 'job', 'posting', 'product', 'plan', 'review', 'blog', 'analytic', 'tag', 'faq', 'pageview',
  'catalog', 'catalogue', 'currency', 'language', 'listing', 'brand', 'city', 'region', 'industry', 'skill', 'testimonial',
]);
/** Tables a public site writes to on every visit. */
const TRACKING_WORDS = new Set(['analytic', 'pageview', 'visit', 'click', 'impression', 'tracking', 'event']);
const PUBLIC_WORD_RE = /\b(?:public(?:ly)?|anyone|everyone|everybody|all users|guests?|catalog(?:ue)?|anonymous|world[- ]readable|visitors?|intentional(?:ly)?|kiosk|no (?:\w+ )?pii|p[uú]blic[oa]s?|herkes|cualquiera|todos pueden|qualquer um)\b/i;

/**
 * Public by design: no user / tenant column, never a payments-or-identity name, and either the policy name or a nearby
 * comment says public / anyone / guest / catalogue, or the table is named like catalogue data (categories, jobs, page_views,
 * analytics_*). Returns the reason, or null.
 */
function publicByDesignReason(t: TableState, policyName: string, comment: string, cfg: RlsProjectConfig, readOnly: boolean, insertOnly: boolean): string | null {
  // A profile-like table has an owner column, but a read-only policy that the author calls public in so many words is a stated intent.
  const statedPublic = readOnly && PUBLIC_WORD_RE.test(comment) && ![...(t.columns ?? [])].some((c) => words(c).some((w) => STRONG_PRIVATE_COLUMN_WORDS.has(w)));
  if (tenantColumnsOf(t, cfg).length > 0 && !statedPublic) return null;
  const ws = words(t.name).flatMap((w, i, all) => (w === 'page' && all[i + 1] === 'view' ? ['pageview'] : [w]));
  if (ws.some((w) => NEVER_PUBLIC_WORDS.has(w))) return null;
  // Only reading, or (for tracking tables) adding a row, is public by design; open UPDATE / DELETE or inserts into a catalogue are not.
  if (!readOnly && !(insertOnly && ws.some((w) => TRACKING_WORDS.has(w)))) return null;
  const owned = tenantColumnsOf(t, cfg).length > 0;
  if (PUBLIC_WORD_RE.test(policyName)) return `the policy is named "${policyName}" and the table has no user or tenant column`;
  if (PUBLIC_WORD_RE.test(comment)) return owned ? 'a comment next to the policy says the read is public' : 'a comment next to the policy says it is public and the table has no user or tenant column';
  const hit = ws.find((w) => CATALOGUE_WORDS.has(w));
  if (hit) return `"${t.name}" looks like catalogue / content data ("${hit}") with no user or tenant column`;
  return null;
}

/** Words in a table or column name that mean the rows are private (an open read of such a table is critical). */
const PRIVATE_DATA_WORDS = new Set([
  'email', 'phone', 'address', 'token', 'secret', 'password', 'credential', 'payment', 'order', 'invoice', 'billing', 'subscription',
  'message', 'chat', 'health', 'medical', 'ssn', 'dob', 'session', 'invite', 'invitation', 'role', 'wallet', 'audit', 'apikey',
]);

/** A column about ordering rows ("sort_order", "display_order", "threshold_order_value"), not about customer orders. */
const ORDERING_COLUMN_WORDS = new Set(['sort', 'display', 'position', 'index', 'by', 'threshold', 'min', 'max', 'priority', 'rank', 'sequence', 'seq', 'list', 'menu', 'idx', 'num']);

function looksPrivateByNameOrColumns(t: TableState): boolean {
  const tableHit = ((): boolean => {
    const compact = t.name.toLowerCase().replace(/[^a-z0-9]+/g, '_');
    return /(^|_)api_?key(_|$)/.test(compact) || words(t.name).some((w) => PRIVATE_DATA_WORDS.has(w));
  })();
  if (tableHit) return true;
  return [...(t.columns ?? [])].some((n) => {
    const compact = n.toLowerCase().replace(/[^a-z0-9]+/g, '_');
    if (/(^|_)api_?key(_|$)/.test(compact)) return true;
    const ws = words(n);
    const ordering = ws.some((w) => ORDERING_COLUMN_WORDS.has(w));
    return ws.some((w) => PRIVATE_DATA_WORDS.has(w) && !(w === 'order' && ordering));
  });
}

/** Words in a table name that mean "reference / lookup data" (types, statuses, countries, plans, settings, specialties, ...). */
const LOOKUP_TABLE_WORDS = new Set([
  'category', 'type', 'status', 'country', 'plan', 'setting', 'lookup', 'list', 'specialty', 'template', 'method', 'shortcut', 'currency',
  'language', 'unit', 'level', 'tag', 'option', 'reference', 'ref', 'catalog', 'catalogue', 'taxonomy', 'enum', 'state', 'region', 'timezone', 'locale',
]);
/** Column words that make even a lookup-named table private (people, health, credentials, money owed). */
const STRONG_PRIVATE_COLUMN_WORDS = new Set([
  'email', 'phone', 'medical', 'prescription', 'ssn', 'salary', 'token', 'secret', 'password', 'credential', 'dob', 'apikey', 'diagnosis',
]);
function isLookupTable(t: TableState): boolean {
  const ws = words(t.name);
  if (!ws.some((w) => LOOKUP_TABLE_WORDS.has(w))) return false;
  if (!t.columns) return true;
  return ![...t.columns].some((c) => /^(?:user_id|patient_id|patient_name|owner_id)$/i.test(c) || words(c).some((w) => STRONG_PRIVATE_COLUMN_WORDS.has(w)));
}

/** Columns that identify a person: an anonymous read of them is a privacy leak, not a catalogue. */
const PII_COLUMN_RE = /(?:^|_)(?:e_?mail|phone|mobile|telephone|tel|address|street|dob|birth_?date|birthday|date_of_birth|ssn|social_security|national_id|passport)(?:$|_)|^(?:email|phone|address|dob|ssn)\w*$/i;
/** Tables that hold people (profiles, users, members, customers, contacts, leads, patients, ...). */
const PEOPLE_TABLE_RE = /(?:^|_)(?:profiles?|users?|members?|accounts?|customers?|people|persons?|contacts?|clients?|leads?|subscribers?|patients?|employees?|students?|attendees?|registrations?|applicants?|candidates?|riders?|drivers?|players?)(?:$|_)/i;

/** The table is a people table with a personal-data column (proof: the columns are in the migration). */
export function peopleTableWithPii(t: TableState): string | null {
  if (!t.columns || !PEOPLE_TABLE_RE.test(t.name.replace(/[^a-z0-9]+/gi, '_'))) return null;
  for (const c of t.columns) if (PII_COLUMN_RE.test(c)) return c;
  return null;
}

export function analyzeRlsModel(model: DbModel, opts: RlsOptions = {}): RlsIssue[] {
  const cfg = opts.config ?? {};
  const exposed = new Set((cfg.exposedSchemas ?? DEFAULT_EXPOSED).map((s) => s.trim().replace(/"/g, '')));
  const rlsUsedElsewhere = model.rlsUsed;
  const gate = Boolean(opts.supabase) || rlsUsedElsewhere;
  const issues: RlsIssue[] = [];

  for (const t of model.tables.values()) {
    if (!exposed.has(t.schema)) continue;
    const verdict = classifyTable(t, cfg);
    const base = {
      table: t.name,
      schema: t.schema,
      sensitivity: verdict.level,
      sensitivityReason: verdict.reason,
      rlsUsedElsewhere,
    };

    if (!t.rls) {
      if (t.rlsUncertain || !apiReachable(t)) continue;
      const severity: RlsSeverity = verdict.level === 'sensitive' ? 'critical' : 'warning';
      if (t.disabledAt) {
        issues.push({ ...base, kind: 'disabled', file: t.disabledAt.file, line: t.disabledAt.line, severity: 'critical' });
      } else if (gate && !t.stub && !model.rlsEverEnabled?.has(`${t.schema}.${t.name}`)) {
        issues.push({ ...base, kind: 'missing', file: t.loc.file, line: t.loc.line, severity });
      }
      continue;
    }

    if (t.policies.size === 0) {
      issues.push({ ...base, kind: 'no-policy', file: t.loc.file, line: t.loc.line, severity: 'info' });
      continue;
    }

    // Group what each permissive policy opens.
    const byPolicy = new Map<string, Opening[]>();
    for (const o of openings(model, t)) {
      if (onlyNonApiRoles(o.policy)) continue;
      const list = byPolicy.get(o.policy.name) ?? [];
      list.push(o);
      byPolicy.set(o.policy.name, list);
    }
    for (const [name, list] of byPolicy) {
      const p = list[0]!.policy;
      const reads = list.filter((o) => o.cmd === 'select');
      const writes = list.filter((o) => o.cmd !== 'select');
      let severity: RlsSeverity | null = null;
      const insertOnly = list.every((o) => o.cmd === 'insert');
      if (verdict.level === 'sensitive') severity = insertOnly && !GRANTS_ACCESS_RE.test(t.name) ? 'warning' : 'critical';
      else if (writes.length > 0) severity = 'warning';
      else if (verdict.level === 'unknown') severity = 'warning';
      if (!severity) continue; // a public table that is only readable: intended
      const pbd = publicByDesignReason(t, name, opts.commentsNear?.(p.loc.file, p.loc.line) ?? '', cfg, list.every((o) => o.cmd === 'select'), insertOnly);
      // An open READ is critical only when the table looks like it holds private data (by name or by column names);
      // a policy that tries to scope rows but compares a column with itself (a broken tenant check) stays critical.
      const readOnlyList = list.every((o) => o.cmd === 'select');
      if (readOnlyList && !verdict.reason.startsWith('listed in') && !list.some((o) => o.why.includes('compares'))) {
        const private_ = looksPrivateByNameOrColumns(t);
        if (severity === 'critical' && (!private_ || CATALOG_LIKE_TABLE_RE.test(t.name) || isLookupTable(t))) severity = 'warning';
        else if (severity === 'warning' && verdict.level === 'unknown' && private_ && !CATALOG_LIKE_TABLE_RE.test(t.name) && !isLookupTable(t) && !verdict.reason.startsWith('config / settings')) severity = 'critical';
      }
      // The public-by-design signal lowers it one more level; a read the author calls public, or a read-only lookup table, is a note.
      const roles0 = [...new Set(list.map((o) => o.role))];
      const strongPrivateColumn = [...(t.columns ?? [])].some((c) => words(c).some((w) => STRONG_PRIVATE_COLUMN_WORDS.has(w)));
      if (pbd && readOnlyList && !strongPrivateColumn && PUBLIC_WORD_RE.test(opts.commentsNear?.(p.loc.file, p.loc.line) ?? '')) severity = 'info';
      else if (pbd) severity = severity === 'critical' ? 'warning' : 'info';
      // An open INSERT by signed-in users into a table with no owner / parent column (a "create a household" sign-up step) cannot forge or touch anyone's rows.
      if (insertOnly && severity === 'warning' && roles0.every((r) => r === 'authenticated') && verdict.level !== 'sensitive' && !GRANTS_ACCESS_RE.test(t.name) && t.columns && t.columns.size > 0 && ![...t.columns].some((c) => /(?:^|_)(?:id|by|user|owner|uid)$/i.test(c) && c.toLowerCase() !== 'id')) severity = 'info';
      // Proof: anon can UPDATE or DELETE every row (policy true for the anon role, privilege granted): anyone with the public key can rewrite or wipe the table. Log / tracking tables are excluded.
      if (severity !== 'critical' && writes.some((o) => o.role === 'anon' && (o.cmd === 'update' || o.cmd === 'delete')) && !LOG_TABLE_RE.test(t.name) && !words(t.name).some((w) => TRACKING_WORDS.has(w))) severity = 'critical';
      // Proof: a people table (profiles, users, members, ...) with a personal-data column (email, phone, address, dob, ssn) that anon can read in full.
      // A "viewable by everyone" policy name is not intent for contact details: critical whatever the public-by-design signal says.
      if (severity !== 'critical' && list.some((o) => o.cmd === 'select' && o.role === 'anon') && peopleTableWithPii(t)) severity = 'critical';
      const relevant = verdict.level === 'public' ? writes : list;
      const roles = [...new Set(relevant.map((o) => o.role))];
      const commands = [...new Set(relevant.map((o) => o.cmd))];
      issues.push({
        ...base,
        kind: 'permissive',
        file: p.loc.file,
        line: p.loc.line,
        severity,
        policy: name,
        command: p.command,
        clause: relevant[0]!.why,
        roles,
        commands,
        readOnly: commands.every((c) => c === 'select'),
        ...(roles.length > 0 && roles.every((r) => r === 'authenticated') && commands.every((c) => c === 'select') ? { signedInOnly: true } : {}),
        ...(pbd ? { publicByDesign: pbd } : {}),
      });
    }
  }
  return issues.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line);
}

/** Directory / catalogue tables that a public read is the point of (salons, levels, categories, products, plans, services, ...). */
const CATALOG_LIKE_TABLE_RE = /^(?:[\w]*_)?(?:salons?|levels?|stylist_levels?|categor(?:y|ies)|products?|plans?|pricing(?:_tiers?)?|services?|menus?|menu_items?|courses?|venues?|locations?|cities|regions?|brands?|tags?|faqs?)$/i;

/** Tables created without RLS (kept for callers that only need that one check). */
export function tablesMissingRls(files: SqlFile[], opts: RlsOptions = {}): MissingRls[] {
  return analyzeRls(files, opts)
    .filter((i) => i.kind === 'missing')
    .map((i) => ({ table: i.table, file: i.file, line: i.line }));
}
