/**
 * Supabase object checks on the replayed migration model (final state only), beyond table RLS:
 *
 *  - Storage: public buckets that look private; `storage.objects` policies that let anon / any
 *    signed-in user read or write a whole bucket (only `bucket_id = 'x'`, no owner check).
 *  - Functions: SECURITY DEFINER functions without `SET search_path` (CWE-426); SECURITY DEFINER
 *    functions in an exposed schema that anon / authenticated may EXECUTE (Postgres grants EXECUTE
 *    to PUBLIC, Supabase to anon and authenticated), and the ones among them that read or write an
 *    RLS-protected table without looking at the caller: they bypass RLS for every caller.
 *  - Views: views in an exposed schema over RLS-protected tables without `security_invoker`
 *    (PG15+), and materialized views there: they run as their owner, so RLS does not apply.
 *  - Triggers: SECURITY DEFINER trigger functions that copy caller-controlled values
 *    (`new.raw_user_meta_data`, `new.role`, ...) into a role / admin table.
 *  - Realtime: sensitive tables in the `supabase_realtime` publication with no RLS or an open
 *    SELECT policy, so every change is broadcast to any subscriber.
 *  - Grants: ALTER DEFAULT PRIVILEGES and `GRANT ... ON ALL TABLES IN SCHEMA` giving anon write
 *    access beyond Supabase's own defaults, and column-level grants that expose secret or personal
 *    columns of rows the role can read.
 *
 * Pure, no I/O. Severity follows data sensitivity (table, bucket and column names, project config).
 */
import { splitStatements, tokenize, type Token } from './lexer';
import { alwaysTrueFor, identValue, type Expr, type Role } from './expr';
import { appliesTo, clauseFor, coversCommand, COMMANDS, DEFAULT_EXPOSED, hasPrivilege, openings, ROLES } from './access';
import { tableKey, triggerFunction, type DbModel, type FunctionState, type PolicyCommand, type PolicyState, type TableState, type ViewState } from './model';
import { classifyBucket, classifyTable, columnLooksPrivate, columnSensitivity, words, type RlsProjectConfig, type Sensitivity } from './sensitivity';

export type DeepSeverity = 'critical' | 'warning' | 'info';

export interface DeepIssue {
  rule: string;
  title: string;
  severity: DeepSeverity;
  file: string;
  line: number;
  cwe: string;
  description: string;
  recommendation: string;
  /** The object the issue is about, e.g. `public.get_invoices` or `storage bucket "kyc"`. */
  object: string;
  /** The issue proves the exploitable condition (e.g. anon can read a private view): keeps critical past the proven-only tier. */
  proven?: boolean;
}

export interface DeepOptions {
  config?: RlsProjectConfig;
  /** The project is clearly Supabase (anon / authenticated / storage / realtime exist). */
  supabase?: boolean;
}

/** Schemas owned by Supabase / Postgres: their functions are not the project's code. */
const SYSTEM_SCHEMAS = new Set([
  'auth', 'storage', 'extensions', 'realtime', 'graphql', 'graphql_public', 'vault', 'pgsodium', 'pgsodium_masks', 'net',
  'supabase_functions', 'supabase_migrations', 'cron', 'pgbouncer', 'pg_catalog', 'information_schema', '_realtime', '_analytics',
]);

const qn = (schema: string, name: string): string => `${schema}.${name}`;
const alive = (model: DbModel, t: TableState): boolean => model.tables.get(tableKey(t.schema, t.name)) === t;
const RANK: Record<Sensitivity, number> = { sensitive: 2, unknown: 1, public: 0 };

function exposedSet(cfg: RlsProjectConfig): Set<string> {
  return new Set((cfg.exposedSchemas ?? DEFAULT_EXPOSED).map((s) => s.trim().replace(/"/g, '')));
}

function who(roles: Role[]): string {
  return roles.map((r) => (r === 'anon' ? 'anyone with your public anon key (no sign-in)' : 'any signed-in user')).join(' and ');
}

// ------------------------------------------------------------------ storage

/** Replace `bucket_id = '<id>'` / `bucket_id in (...)` with TRUE when it selects `chosen`, FALSE otherwise. */
function forBucket(e: Expr | null, chosen: string | null): Expr | null {
  if (!e) return e;
  const isBucketCol = (x: Expr): boolean => x.k === 'col' && x.parts[x.parts.length - 1] === 'bucket_id';
  const lit = (x: Expr): string | null => (x.k === 'const' && typeof x.v === 'string' ? x.v : x.k === 'cast' ? lit(x.e) : null);
  switch (e.k) {
    case 'bin': {
      if (e.op === '=' && ((isBucketCol(e.l) && lit(e.r) !== null) || (isBucketCol(e.r) && lit(e.l) !== null))) {
        const v = lit(isBucketCol(e.l) ? e.r : e.l);
        return { k: 'const', v: chosen !== null && v === chosen };
      }
      return { ...e, l: forBucket(e.l, chosen)!, r: forBucket(e.r, chosen)! };
    }
    case 'in':
      if (isBucketCol(e.e) && e.list && e.list.every((x) => lit(x) !== null)) {
        const hit = chosen !== null && e.list.some((x) => lit(x) === chosen);
        return { k: 'const', v: e.neg ? !hit : hit };
      }
      return e;
    case 'and':
    case 'or':
      return { ...e, args: e.args.map((a) => forBucket(a, chosen)!) };
    case 'not':
      return { ...e, e: forBucket(e.e, chosen)! };
    case 'cast':
      return { ...e, e: forBucket(e.e, chosen)! };
    default:
      return e;
  }
}

function bucketsNamed(e: Expr | null, out = new Set<string>()): Set<string> {
  if (!e) return out;
  const lit = (x: Expr): string | null => (x.k === 'const' && typeof x.v === 'string' ? x.v : x.k === 'cast' ? lit(x.e) : null);
  const isBucketCol = (x: Expr): boolean => x.k === 'col' && x.parts[x.parts.length - 1] === 'bucket_id';
  switch (e.k) {
    case 'bin':
      if (isBucketCol(e.l) && lit(e.r) !== null) out.add(lit(e.r)!);
      else if (isBucketCol(e.r) && lit(e.l) !== null) out.add(lit(e.l)!);
      bucketsNamed(e.l, out);
      bucketsNamed(e.r, out);
      break;
    case 'in':
      if (isBucketCol(e.e)) e.list?.forEach((x) => lit(x) !== null && out.add(lit(x)!));
      break;
    case 'and':
    case 'or':
      e.args.forEach((a) => bucketsNamed(a, out));
      break;
    case 'not':
    case 'cast':
      bucketsNamed(e.e, out);
      break;
    default:
      break;
  }
  return out;
}

interface StorageOpening {
  role: Role;
  cmd: Exclude<PolicyCommand, 'all'>;
  bucket: string | null;
}

/** Bucket-name words that mean private files even when nothing else is known. */
const CLEARLY_PRIVATE_BUCKET_WORDS = new Set(['private', 'invoice', 'document', 'doc', 'upload', 'backup', 'export', 'kyc', 'id', 'medical']);

function storageChecks(model: DbModel, cfg: RlsProjectConfig, out: DeepIssue[]): void {
  const objects = model.tables.get(tableKey('storage', 'objects'));
  const restrictive = objects ? [...objects.policies.values()].filter((q) => !q.permissive) : [];
  const policyOpens = (p: PolicyState): StorageOpening[] => {
    const opens: StorageOpening[] = [];
    for (const role of ROLES) {
      if (!appliesTo(p, role)) continue;
      for (const cmd of COMMANDS) {
        if (!coversCommand(p, cmd)) continue;
        const cl = clauseFor(p, cmd);
        if (!cl.present) continue;
        const named = [...bucketsNamed(cl.expr)];
        const candidates: (string | null)[] = named.length ? named : [null];
        for (const bucket of candidates) {
          if (!alwaysTrueFor(forBucket(cl.expr, bucket), { role })) continue;
          // A restrictive policy we cannot prove true for this bucket closes the gap.
          const closed = restrictive.some((q) => appliesTo(q, role) && coversCommand(q, cmd) && clauseFor(q, cmd).present && !alwaysTrueFor(forBucket(clauseFor(q, cmd).expr, bucket), { role }));
          if (!closed) opens.push({ role, cmd, bucket });
        }
      }
    }
    return opens;
  };
  /** Can anon (no sign-in) write into this bucket through an always-true policy? Signed-in uploads are the normal pattern. */
  const writableByAnyone = (id: string): boolean =>
    objects !== null && objects !== undefined &&
    [...objects.policies.values()].some((p) => p.permissive && policyOpens(p).some((o) => o.cmd !== 'select' && o.role === 'anon' && (o.bucket === null || o.bucket === id)));
  for (const b of model.buckets.values()) {
    if (!b.public) continue;
    const v = classifyBucket(b.id, cfg);
    if (v.level === 'public') continue;
    // Critical only when the bucket is also writable by anyone, was marked private by the project config, or its name clearly says private files.
    const writable = writableByAnyone(b.id);
    const clearlyPrivate = v.reason === 'listed in sensitiveBuckets' || words(b.id).some((w) => CLEARLY_PRIVATE_BUCKET_WORDS.has(w));
    const critical = v.level === 'sensitive' && (writable || clearlyPrivate);
    out.push({
      rule: 'storage-bucket-public',
      title: critical ? `Storage bucket "${b.id}" is public but looks private` : `Storage bucket "${b.id}" is public — review required: is that intended?`,
      severity: critical ? 'critical' : 'warning',
      file: b.loc.file,
      line: b.loc.line,
      cwe: 'CWE-284',
      object: `storage bucket "${b.id}"`,
      description:
        `Anyone who has or guesses a file's path can download it from "${b.id}" without signing in: for a public bucket, Storage serves ` +
        `GET /storage/v1/object/public/${b.id}/<path> to everyone and does not check any policy on storage.objects. ` +
        `Paths are often predictable (user id + file name). ${critical ? `${writable ? 'Anyone can also write into it. ' : ''}The bucket name suggests private files (${v.reason}).` : 'Public by design if these files are meant to be public (audio, images, site assets). DeployReady cannot tell; list the bucket under publicBuckets or sensitiveBuckets in .deployready.json to settle it.'} ` +
        'This is the final state after replaying the migrations in order.',
      recommendation:
        `Make the bucket private and hand out signed URLs: update storage.buckets set public = false where id = '${b.id}'; then add an owner-scoped read policy, e.g. ` +
        `create policy "owners read ${b.id}" on storage.objects for select to authenticated using (bucket_id = '${b.id}' and (storage.foldername(name))[1] = (select auth.uid())::text); ` +
        'and serve files with createSignedUrl().',
    });
  }

  if (!objects) return;
  const known = [...model.buckets.keys()];
  const bucketVerdict = (id: string | null): { level: Sensitivity; reason: string } => {
    if (id !== null) return classifyBucket(id, cfg);
    // No bucket filter: the policy covers every bucket.
    let best: { level: Sensitivity; reason: string } = { level: 'unknown', reason: 'the policy applies to every bucket' };
    for (const k of known) {
      const v = classifyBucket(k, cfg);
      if (RANK[v.level] > RANK[best.level]) best = { level: v.level, reason: `the policy applies to every bucket, including "${k}" (${v.reason})` };
    }
    return best;
  };
  for (const p of objects.policies.values()) {
    if (!p.permissive) continue;
    const opens = policyOpens(p);
    if (!opens.length) continue;
    let severity: DeepSeverity | null = null;
    const bump = (s: DeepSeverity): void => {
      if (!severity || (s === 'critical') || (s === 'warning' && severity === 'info')) severity = s;
    };
    const reasons = new Set<string>();
    for (const o of opens) {
      const v = bucketVerdict(o.bucket);
      const isPublicBucket = o.bucket !== null && model.buckets.get(o.bucket)?.public === true;
      if (o.cmd === 'select') {
        if (v.level === 'public' || (isPublicBucket && v.level !== 'sensitive')) continue;
        bump(v.level === 'sensitive' ? 'critical' : 'warning');
      } else if (o.role === 'anon') {
        bump(v.level === 'public' ? 'warning' : 'critical');
      } else if (o.cmd === 'insert') {
        if (v.level === 'public') continue;
        bump('warning');
      } else {
        bump(v.level === 'sensitive' ? 'critical' : 'warning');
      }
      reasons.add(v.reason);
    }
    if (!severity) continue;
    const roles = [...new Set(opens.map((o) => o.role))];
    const cmds = [...new Set(opens.map((o) => o.cmd.toUpperCase()))];
    const buckets = [...new Set(opens.map((o) => o.bucket))];
    const bucketText = buckets.includes(null) ? 'every bucket' : buckets.map((b) => `"${b}"`).join(', ');
    const anyWrite = opens.some((o) => o.cmd !== 'select');
    const cl = clauseFor(p, opens[0]!.cmd);
    const example = buckets.find((b): b is string => b !== null) ?? 'documents';
    out.push({
      rule: 'storage-policy-permissive',
      title: `Storage policy "${p.name}" lets ${roles.join(' and ')} ${cmds.join('/')} every file in ${bucketText}`,
      severity,
      file: p.loc.file,
      line: p.loc.line,
      cwe: 'CWE-285',
      object: `storage.objects policy "${p.name}"`,
      description:
        `${who(roles)} can ${anyWrite ? 'read, upload, overwrite or delete' : 'list and download'} other users' files in ${bucketText}. ` +
        `Policy "${p.name}" on storage.objects (FOR ${p.command.toUpperCase()}) only checks the bucket — ${cl.label} (${cl.text}) — ` +
        'and never ties the file to its owner (owner / owner_id = auth.uid(), or the first folder of the path = auth.uid()). ' +
        `${[...reasons].join('; ')}. This is the final state after replaying the migrations in order.`,
      recommendation:
        `Scope the policy to the file's owner, e.g. ${anyWrite ? 'with check' : 'using'} (bucket_id = '${example}' and (storage.foldername(name))[1] = (select auth.uid())::text) ` +
        `or (bucket_id = '${example}' and owner_id = (select auth.uid())::text), and upload files under "<user id>/<file>". ` +
        'If the files are meant to be public (avatars, site assets), list the bucket under publicBuckets in .deployready.json.',
    });
  }
}

// ------------------------------------------------------------------ functions

interface BodyRef {
  table: TableState;
  write: boolean;
}

function pathList(f: FunctionState): string[] {
  if (f.searchPath === null) return f.createPath;
  return f.searchPath
    .split(',')
    .map((x) => x.trim().replace(/^"|"$/g, ''))
    .filter((x) => x && x !== "''" && x !== '$user');
}

/** Tables a function body reads (FROM / JOIN) or writes (INSERT INTO / UPDATE / DELETE FROM). */
function bodyRefs(model: DbModel, f: FunctionState): BodyRef[] {
  const toks = tokenize(f.body);
  const path = pathList(f);
  const out: BodyRef[] = [];
  const resolve = (k: number): { t: TableState; end: number } | null => {
    let j = k;
    if (toks[j]?.type === 'word' && toks[j]!.value === 'only') j++;
    const parts: string[] = [];
    const first = identValue(toks[j]);
    if (!first) return null;
    parts.push(first);
    j++;
    while (toks[j]?.type === 'punct' && toks[j]!.value === '.' && identValue(toks[j + 1])) {
      parts.push(identValue(toks[j + 1])!);
      j += 2;
    }
    if (parts.length >= 2) {
      const t = model.tables.get(tableKey(parts[parts.length - 2]!, parts[parts.length - 1]!));
      return t ? { t, end: j } : null;
    }
    for (const s of path) {
      const t = model.tables.get(tableKey(s, parts[0]!));
      if (t) return { t, end: j };
    }
    return null;
  };
  for (let k = 0; k < toks.length; k++) {
    const t = toks[k]!;
    if (t.type !== 'word') continue;
    const prev = toks[k - 1];
    if (t.value === 'from' || t.value === 'join') {
      const write = t.value === 'from' && prev?.type === 'word' && prev.value === 'delete';
      const r = resolve(k + 1);
      if (r) out.push({ table: r.t, write });
    } else if (t.value === 'into' && prev?.type === 'word' && prev.value === 'insert') {
      const r = resolve(k + 1);
      if (r) out.push({ table: r.t, write: true });
    } else if (t.value === 'update' && !(prev?.type === 'word' && (prev.value === 'do' || prev.value === 'for'))) {
      const r = resolve(k + 1);
      if (r) out.push({ table: r.t, write: true });
    }
  }
  return out;
}

/** The body looks at who is calling: auth.uid(), auth.jwt(), auth.role(), current_user. */
/** An internal guard helper called anywhere in the body (`_req_admin()`, `_require_staff()`, `x_assert_y()`, `is_admin()`, `has_role()`): the function was written with a caller check in mind. */
const INTERNAL_GUARD_CALL_RE = /(?<![A-Za-z0-9])(?:\w+\.)?(?:_req_\w+|_require_\w+|\w*_assert_\w+|is_admin|has_role)\s*\(/i;

function bodyChecksCaller(body: string): boolean {
  return (
    /\bauth\s*\.\s*(?:uid|jwt|role)\s*\(|\bcurrent_user\b|\bsession_user\b|\bcurrent_setting\s*\(\s*'request\.jwt/i.test(body) ||
    // A role / admin helper called in the body (`if not is_admin() then raise ...`, `has_role(auth.uid(), 'admin')`).
    // A credential check that raises before anything else runs (`if not public.verify_admin_pin(_pin) then raise ...`).
    /\bif\s+(?:not\s+)?\(?\s*[\w.]*(?:verify|validate|check|authenticate)_\w*(?:pin|password|passcode|token|secret|admin|key|code|access)\w*\s*\([^;]{0,120}\bthen\s+(?:raise|return\s+(?:false|null))/i.test(body) ||
    /(?<![A-Za-z0-9])(?:public\.)?_*(?:is_admin|is_super_?admin|is_org_admin|is_staff|has_role|has_permission|has_any_role|user_has_role|require_(?:admin|role)|is_service_role)\w*\s*\(|\bcheck_(?:admin|role|permission)s?\s*\(/i.test(body) ||
    // An admin predicate in any naming (`if not public.is_current_user_admin() then raise exception ...`, `has_admin_access()`).
    /\bif\s+(?:not\s+)?\(?\s*[\w.]*(?:is|has|check)_(?!\w*exist)\w*(?:admin|staff|moderator|superuser|super_user)\w*\s*\([^;]{0,120}\bthen\s+(?:raise|return)/i.test(body) ||
    // An org / tenant membership helper that resolves the caller (`get_user_org_id()`, `is_org_member(org)`, `has_org_access(org)`, `current_org()`).
    /(?<![A-Za-z0-9])(?:\w+\.)?_*(?:get_(?:user|my|current)_?\w*(?:org|tenant|workspace|team|company|account|business|branch)\w*|(?:current|my|user)_(?:org|tenant|workspace|team|company|client|user|staff|member|customer|profile|account|employee|business|branch)\w*|(?:is|has|can)_\w*(?:member|org|tenant|workspace|team)\w*|\w*(?:member_of|belongs_to|has_(?:org|tenant|team)_access)\w*)\s*\(/i.test(body) ||
    // A `require_*` / `assert_*` helper (`staff_require_superadmin(...)`, `assert_caller_is_owner()`): it raises unless the caller qualifies.
    /(?<![A-Za-z0-9])(?:\w+\.)?\w*(?:require|assert)_(?!\w*(?:exist|creat|default|seed|init|bootstrap))(?:\w*(?:admin|role|staff|owner|member|org|tenant|auth|user|caller|access|permission|manager|super)\w*)\s*\(/i.test(body) ||
    // An ownership / role predicate on the resource (`is_article_owner(id)`, `is_project_editor(id)`, `can_manage_team(id)`) used as a gate.
    /(?<![A-Za-z0-9])(?:\w+\.)?_*(?:is|has|can|user_is|user_can)_\w*(?:owner|author|editor|collaborator|participant|manager|moderator|superadmin|super_admin)\w*\s*\(/i.test(body) ||
    // An explicit role comparison used as a gate (`if v_role not in ('admin','owner') then raise ...`).
    /\bif\b[^;]{0,160}?\b\w*role\w*\s*(?:=|<>|!=|(?:not\s+)?in\b)\s*\(?\s*'(?:admin|super_?admin|owner|staff|moderator|manager|service_role)'/i.test(body) ||
    // A named predicate used as a gate (`if not creative_lineage_owner_allowed(p_user_id) then raise ...`): the body refuses callers it does not approve.
    /\bif\s+(?:not\s+)?\(?\s*[\w.]*(?:owner|allow|permit|authori[sz]|access|member|staff|admin|role|entitle|ownership)(?!\w*exist)\w*\s*\([^;]{0,160}\)\s*\)?\s*(?:is\s+not\s+true\s*)?then\s+(?:raise|return)/i.test(body) ||
    // A guard helper called as a statement (`perform require_doctor();`, `perform admin_guard();`, `select assert_caller()`), a `*_guard()` / `require_*()` call anywhere, or a staff predicate in another spelling (`e_staff()`, `es_admin()`).
    /(?<![A-Za-z0-9])(?:perform|select)\s+(?:\w+\.)?_*(?:require|assert|ensure|check|verify|guard|authorize|authorise)\w*\s*\(/i.test(body) ||
    /(?<![A-Za-z0-9])(?:\w+\.)?_*(?:\w+_guard|require_(?!\w*(?:exist|creat|default|seed|init|bootstrap))\w+|(?:e|es|is)_(?:staff|admin|doctor|medico|owner|manager|superadmin)\w*|auth_\w*_id)\s*\(/i.test(body) ||
    // Session-scoped helpers: `get_my_student_id()`, `current_teacher_id()`, `current_setting('app.user_id')`, and a zero-argument `is_teacher()` gate.
    /(?<![A-Za-z0-9])(?:\w+\.)?_*(?:get_my|get_current|my|current)_\w+\s*\(\s*\)|\bcurrent_setting\s*\(\s*'(?:app|request)\./i.test(body) ||
    /\bif\s+(?:not\s+)?\(?\s*(?:\w+\.)?is_\w+\s*\(\s*\)\s*\)?\s*then\s+(?:raise|return)/i.test(body) ||
    // The body rejects unauthorised callers explicitly.
    /\braise\s+exception\s+'[^']*\b(?:not\s+(?:authori[sz]ed|allowed)|unauthori[sz]ed|forbidden|permission\s+denied|access\s+denied|insufficient\s+privileges?)\b/i.test(body)
  );
}

/** Insert-only capture of a lead / contact / waitlist form: callable by anyone on purpose, it reads nothing back and changes no existing row. */
const LEAD_TABLE_RE = /(?:lead|contact|waitlist|wait_list|newsletter|subscriber|inquir|enquir|demo_?request|early_?access|signup_?request|callback_?request|quote_?request|feedback)/i;
function isLeadCapture(body: string, hits: BodyRef[]): boolean {
  if (hits.length === 0 || !hits.every((h) => h.write && LEAD_TABLE_RE.test(h.table.name))) return false;
  const text = body.replace(/--[^\n]*/g, ' ').replace(/\bon\s+conflict\b[^;]*?\bdo\s+(?:update\s+set[^;]*|nothing)/gi, ' ');
  return !/\b(?:delete\s+from|truncate)\b|\bupdate\s+[\w."]+\s+set\b|\bselect\b[^;]*\bfrom\b/i.test(text.replace(/\binsert\s+into[^;]*?\bselect\b/gi, 'insert into '));
}

function fnSignature(f: FunctionState): string {
  return `${qn(f.schema, f.name)}(${f.args.replace(/\s+default\s+[^,]+/gi, '')})`;
}

/**
 * A tiny read helper: returns only ids, booleans or roles (`get_user_roles(uid)`, `is_admin()`, `get_employer_merchant_ids(uid)`) and writes
 * nothing. It is the helper pattern RLS policies call; it leaks which ids / roles exist, not private rows.
 */
/**
 * The role / membership helper Supabase's own docs recommend for policies: `is_*` / `has_*` / `can_*`, fixed search_path, returns one boolean,
 * body is a single `select exists (...)` with no writes. It leaks one bit per call, which RLS policies need it to compute.
 */
function booleanPolicyHelper(f: FunctionState, hits: BodyRef[], usedByPolicy = false): boolean {
  if (hits.some((h) => h.write)) return false;
  if (hits.length === 0) return false;
  // Over authorization tables (roles, membership, enrolment, ownership links) always; over any other table only when a policy of this project calls the helper (that is what it exists for): a boolean about invoices or messages that no policy uses is still a data probe.
  const authTables = hits.every((h) => /role|member|enrol|permission|relation|assign|staff|admin|team|org|tenant|workspace|course|class|student|teacher|parent|access|grant|owner/i.test(h.table.name));
  if (!authTables && !usedByPolicy) return false;
  if (f.searchPath === null && !usedByPolicy) return false;
  if (!/^(?:boolean|bool)$/i.test(f.returns.trim()) || !/^(?:is|has|can|user_is|user_has|user_can)_\w+$/i.test(f.name)) return false;
  if (/\b(?:insert\s+into|update\s+[\w."]+\s+set|delete\s+from|truncate|execute|perform)\b/i.test(f.body)) return false;
  return /^\s*(?:begin\s+return\s+)?select\s+exists\s*\(/i.test(f.body.trim()) || /^\s*select\s+(?:count\(\*\)\s*>\s*0|\w+\s*=\s*\w+)\b/i.test(f.body.trim());
}

/** Is the function called from the USING / WITH CHECK text of any policy in the project? */
function usedInPolicy(model: DbModel, f: FunctionState): boolean {
  const re = new RegExp(`(?<![\\w])${f.name.replace(/[^\w]/g, '')}\\s*\\(`, 'i');
  for (const t of model.tables.values()) for (const p of t.policies.values()) if (re.test(p.usingText) || re.test(p.checkText)) return true;
  return false;
}

function tinyReadHelper(f: FunctionState, hits: BodyRef[], usedByPolicy = false): boolean {
  if (hits.some((h) => h.write)) return false;
  if (booleanPolicyHelper(f, hits, usedByPolicy)) return true;
  const ret = f.returns.trim().toLowerCase();
  const setOf = /^setof\s+([\w."]+)$/.exec(ret);
  const scalarRet = SCALAR_RETURN_RE.test(ret) || (!!setOf && !/^(?:record|json|jsonb|text\[\])$/.test(setOf[1]!) && !/\./.test(setOf[1]!.replace(/^public\./, '')));
  if (!scalarRet) return false;
  // A one-value probe that takes an argument (has_role(_user_id, _role)) stays a warning: one bit per call about anyone; a set of ids / roles is an enumeration helper.
  if (!setOf && f.args.trim() !== '') return false;
  if (/\b(?:insert\s+into|update\s+[\w."]+\s+set|delete\s+from|truncate|execute)\b/i.test(f.body)) return false;
  const m = /\bselect\s+(?:distinct\s+)?([\s\S]+?)\s+from\b/i.exec(f.body);
  if (!m) return false;
  const items = m[1]!.split(',').map((x) => x.trim().replace(/\s+as\s+\w+$/i, '').replace(/^[\w"]+\./, '').replace(/"/g, ''));
  if (items.length !== 1) return false;
  const it = items[0]!;
  return /^(?:id|role|roles|app_role|\w+_id|\w+_ids|\w+_role|true|1|exists\s*\(.*|count\s*\(.*)$/is.test(it);
}

const SCALAR_RETURN_RE = /^(?:boolean|bool|smallint|integer|int|int2|int4|int8|bigint|numeric|decimal|real|double precision|float\d?|uuid|void)\b/i;

/**
 * A function that reads no application table: pure computation (a password-strength check, a formatter) or catalogue
 * metadata (`pg_*`, `information_schema` only). Every `from` / `join` target must be a system relation; a bare variable
 * after `from` (`extract(epoch from ts)`) is treated as a table, so the check stays conservative.
 */
function touchesNoUserTables(body: string): boolean {
  const text = body.replace(/--[^\n]*/g, ' ').replace(/'(?:[^']|'')*'/g, "''");
  if (/\b(?:insert\s+into|delete\s+from|truncate|update\s+[\w."]+\s+set)\b/i.test(text)) return false;
  for (const m of text.matchAll(/\b(?:from|join)\s+([\w."]+)\s*(\()?/gi)) {
    const target = m[1]!.replace(/"/g, '').toLowerCase();
    if (m[2]) continue; // a function call: `from now()`, `from generate_series(...)`
    if (/^(?:pg_catalog\.|information_schema\.)/.test(target) || /^pg_/.test(target) || /^information_schema/.test(target)) continue;
    return false;
  }
  return true;
}


function splitTop(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of text) {
    if (ch === '(') depth++;
    else if (ch === ')') depth--;
    if (ch === ',' && depth === 0) {
      parts.push(cur);
      cur = '';
    } else cur += ch;
  }
  if (cur.trim()) parts.push(cur);
  return parts.map((x) => x.trim()).filter(Boolean);
}

/** Argument names of a function (`_user_id uuid, _token text default ''` -> `_user_id`, `_token`). */
function argNames(f: FunctionState): string[] {
  return splitTop(f.args)
    .map((a) => a.replace(/^(?:in|out|inout|variadic)\s+/i, '').trim().split(/\s+/)[0]!.replace(/"/g, '').toLowerCase())
    .filter(Boolean);
}

/** Column names of `returns table(a int, b text)`, or null for any other return type. */
function returnColumns(f: FunctionState): string[] | null {
  const m = /^table\s*\(([\s\S]*)\)\s*$/i.exec(f.returns.trim());
  if (!m) return null;
  return splitTop(m[1]!).map((c) => c.split(/\s+/)[0]!.replace(/"/g, '').toLowerCase());
}

/** Soft reasons that mean the caller must already hold a secret (token, PIN, credential, several facts): info. Limited-column reasons stay warnings. */
const GATED_SOFT_RE = /^it (?:is gated by the secret argument|is a login)/;

const OWNER_ARG_RE = /(?:^|_)(?:user|owner|account|profile|member|customer|client|tenant|org|organization|team|workspace|company)(?:_?id|_?uuid)?(?:_param)?$|^(?:p_|_)?(?:uid|user_id|owner_id)$/;
const PASSWORD_ARG_RE = /(?:^|_)(?:password|passwd|pwd|pin|otp)(?:$|_)/;
const SECRET_ARG_RE = /(?:^|_)(?:token|secret|passcode|signature|api_?key|share_?key|access_?code|invite_?code)(?:$|_)/;

/**
 * Why a definer RPC that touches a sensitive table is only a warning, or null when it stays critical.
 * Token-gated lookups, aggregate / public-column readers and scheduled-style jobs with no caller input
 * are intentional patterns; reads that return private-looking columns or take a user id, and writes that
 * take caller input, keep their critical severity.
 */
function credentialArg(f: FunctionState): string | undefined {
  return argNames(f).find((n) => PASSWORD_ARG_RE.test(n) && new RegExp(`(?:crypt|digest)\\s*\\(\\s*${n.replace(/[^\w]/g, '')}\\b|\\bcrypt\\s*\\([^;]{0,80}\\b${n.replace(/[^\w]/g, '')}\\b|\\b${n.replace(/[^\w]/g, '')}\\b[^;]{0,60}\\b(?:crypt|digest|check_password|verify_password)\\s*\\(`, 'i').test(f.body));
}

/** Arguments that are pieces of knowledge only the right person has (an order reference, a phone number, a tracking code, an email). */
const KNOWLEDGE_ARG_RE = /(?:^|_)(?:ref|reference|tracking|order_?(?:no|number|ref|id|code)|phone|mobile|email|code|pin|number|confirmation|booking_?ref)(?:$|_)/;

function softDefinerReason(f: FunctionState, hits: BodyRef[]): string | null {
  const names = argNames(f);
  const writes = hits.some((h) => h.write);
  // A read that needs two or more knowledge factors together (`where ref = p_ref and phone = p_phone`) is a proof-of-knowledge lookup.
  if (!writes) {
    const used = names.filter((n) => KNOWLEDGE_ARG_RE.test(n) && new RegExp(`=\\s*${n.replace(/[^\w]/g, '')}\\b|\\b${n.replace(/[^\w]/g, '')}\\s*=`, 'i').test(f.body));
    if (used.length >= 2 && !names.some((n) => OWNER_ARG_RE.test(n))) return `it needs several pieces of knowledge together (${used.join(', ')}) before it returns a row`;
  }
  const gate = names.find((n) => SECRET_ARG_RE.test(n) && new RegExp(`\\b${n.replace(/[^\w]/g, '')}\\b`, 'i').test(f.body));
  if (gate) return `it is gated by the secret argument "${gate}" (a capability token the caller must know)`;
  // A login / verification RPC: the caller must supply a password or PIN that the body checks with crypt() / a hash compare.
  const cred = credentialArg(f);
  if (cred) return `it is a login / verification function that checks the credential argument "${cred}" before returning anything`;
  if (!writes) {
    const cols = returnColumns(f);
    // A function that takes someone's id and returns anything about them is a lookup of that person: soft only when it is a *public* lookup by name.
    const takesOwnerId = names.some((n) => OWNER_ARG_RE.test(n));
    if (cols && cols.length && !cols.some((c) => columnLooksPrivate(c)) && (!takesOwnerId || /public/i.test(f.name))) return 'it returns only limited, non-private columns (public profile or aggregate data)';
    if (!cols && names.length > 0 && !names.some((n) => OWNER_ARG_RE.test(n)) && /^(?:text|varchar|character varying|integer|int|bigint|numeric|boolean|bool)\b/i.test(f.returns.trim())) {
      return 'it takes no user id and returns a single value';
    }
    return null;
  }
  return null;
}


/** RPCs whose whole job is to flip a payment / order to paid (`mark_order_paid`, `confirm_payment`, `set_paid`). */
const PAYMENT_MARKER_NAME_RE = /^(?:_*mark_\w*paid\w*|_*set_\w*paid\w*|\w*_mark_paid|_*confirm_\w*payment\w*|_*mark_payment\w*|_*payment_(?:confirmed|received|succeeded)\w*|_*(?:complete|finali[sz]e)_(?:payment|checkout)\w*|_*mark_\w*(?:purchased|settled)\w*)$/i;
const PAYMENT_TABLE_RE = /\b(?:update\s+(?:only\s+)?(?:[\w"]+\.)?"?\w*(?:payment|order|invoice|transaction|checkout|purchase|booking|subscription|billing)\w*"?\s+set\b)/i;
const PAID_SET_RE = /\bset\b[^;]*\b(?:status|paid|is_paid|paid_at|payment_status|payment_state|state)\b\s*=/i;

/** A payment-marking function that updates a payments / orders status and never checks who is calling or a provider signature / secret. */
function isUnguardedPaymentMarker(f: FunctionState): boolean {
  if (!PAYMENT_MARKER_NAME_RE.test(f.name)) return false;
  if (!PAYMENT_TABLE_RE.test(f.body) || !PAID_SET_RE.test(f.body)) return false;
  if (argNames(f).some((n) => SECRET_ARG_RE.test(n) && new RegExp(`\\b${n.replace(/[^\w]/g, '')}\\b`, 'i').test(f.body))) return false;
  return !bodyChecksCaller(f.body);
}

function functionChecks(model: DbModel, cfg: RlsProjectConfig, exposed: Set<string>, out: DeepIssue[]): void {
  for (const f of model.functions.values()) {
    if (f.kind !== 'function' || !f.securityDefiner || SYSTEM_SCHEMAS.has(f.schema)) continue;
    const sig = fnSignature(f);
    const isTrigger = /^(?:trigger|event_trigger)\b/.test(f.returns);

    if (f.searchPath === null) {
      out.push({
        rule: 'security-definer-search-path',
        title: `SECURITY DEFINER function ${qn(f.schema, f.name)} has no fixed search_path`,
        severity: 'warning',
        file: f.loc.file,
        line: f.loc.line,
        cwe: 'CWE-426',
        object: sig,
        description:
          `${qn(f.schema, f.name)} runs with its owner's privileges but resolves table and function names through the CALLER's search_path. ` +
          'Someone who can create objects in a schema on that path (or a temporary table, which Postgres searches first) can make the function ' +
          'read or call their object instead of yours, with the owner\'s rights. Postgres and Supabase both recommend pinning search_path on every SECURITY DEFINER function.',
        recommendation: `alter function ${sig} set search_path = ''; and schema-qualify every name in the body (public.profiles, auth.uid()). If that is too much, use set search_path = public, pg_temp.`,
      });
    }

    if (isTrigger || !exposed.has(f.schema)) continue;
    const callers = ROLES.filter((r) => f.execute.has(r) || f.execute.has('public'));
    if (!callers.length) continue;
    const guarded = bodyChecksCaller(f.body);
    if (!guarded && isUnguardedPaymentMarker(f)) {
      const anonCan = callers.includes('anon');
      out.push({
        rule: 'payment-marking-rpc-open',
        title: `RPC ${qn(f.schema, f.name)} marks payments or orders as paid and ${anonCan ? 'anyone' : 'any signed-in user'} can call it`,
        severity: anonCan ? 'critical' : 'warning',
        file: f.loc.file,
        line: f.loc.line,
        cwe: 'CWE-862',
        object: sig,
        description:
          `${who(callers)} can call ${qn(f.schema, f.name)} (POST /rest/v1/rpc/${f.name}) and it updates the status of a payment / order row as its owner. ` +
          'The body checks neither who is calling nor a payment-provider signature or secret, so a caller can mark any order paid without paying and get the goods or access for free.' +
          (anonCan ? '' : ' Rated warning because only signed-in users can execute it; any account can still pick any order id.'),
        recommendation: `Only your payment webhook should mark payments paid: keep the update in a server-side handler that verifies the provider's signature, or ${`revoke execute on function ${sig} from public, anon, authenticated; grant execute on function ${sig} to service_role;`}`,
      });
      continue;
    }
    const hits = guarded ? [] : bodyRefs(model, f).filter((r) => r.table.rls && !r.table.forced);
    let worst: { ref: BodyRef; level: Sensitivity; reason: string } | null = null;
    for (const ref of hits) {
      const v = classifyTable(ref.table, cfg);
      if (v.level === 'public' && !ref.write) continue;
      const level: Sensitivity = v.level === 'public' ? 'unknown' : v.level;
      if (!worst || RANK[level] > RANK[worst.level] || (RANK[level] === RANK[worst.level] && ref.write && !worst.ref.write)) worst = { ref, level, reason: v.reason };
    }
    const revoke = `revoke execute on function ${sig} from public, anon${callers.includes('authenticated') ? ', authenticated' : ''};`;
    if (worst) {
      const tname = qn(worst.ref.table.schema, worst.ref.table.name);
      // A read-only helper that returns one boolean / number / id (has_role, is_admin, credits_left) is the
      // pattern Supabase recommends for policies: it leaks one value per call, not rows. Still worth fixing, not critical.
      const scalarOnly = SCALAR_RETURN_RE.test(f.returns);
      const soft = worst.level === 'sensitive' ? softDefinerReason(f, hits) : null;
      const credCheck = !!credentialArg(f);
      // EXECUTE was revoked from PUBLIC and from authenticated on purpose (a server-only job); only the API's default `anon` grant is left to remove.
      const authenticatedOnly = !f.execute.has('public') && !f.execute.has('anon');
      // Anon and authenticated were both revoked on purpose (only a server role is meant to call it), or the body calls an internal admin guard: review item, not an open function.
      const lockedDown = !f.execute.has('anon') && !f.execute.has('authenticated');
      const internalGuard = INTERNAL_GUARD_CALL_RE.test(f.body);
      const serverOnlyLockdown = !f.execute.has('public') && !f.execute.has('authenticated') && callers.every((r) => r === 'anon');
      out.push({
        rule: 'security-definer-rls-bypass',
        title: `RPC ${qn(f.schema, f.name)} ${worst.ref.write ? 'writes' : 'reads'} ${tname} as its owner, bypassing RLS`,
        // Critical needs proof: an anonymous caller can run it. EXECUTE revoked from PUBLIC / anon (granted to signed-in users or the server only) is a review item.
        severity: isLeadCapture(f.body, hits) || credCheck || tinyReadHelper(f, hits, usedInPolicy(model, f)) || (worst.level !== 'sensitive' && !hits.some((h) => h.write) && /^(?:get|list|search|find|fetch|count|lookup|public|check)_|public/i.test(f.name)) || (soft && GATED_SOFT_RE.test(soft)) || serverOnlyLockdown || lockedDown || internalGuard ? 'info' : worst.level === 'sensitive' && !soft && !serverOnlyLockdown && !authenticatedOnly && !(scalarOnly && !hits.some((h) => h.write)) ? 'critical' : 'warning',
        file: f.loc.file,
        line: f.loc.line,
        cwe: 'CWE-285',
        object: sig,
        description:
          `${who(callers)} can call ${qn(f.schema, f.name)} through the API (POST /rest/v1/rpc/${f.name}) and it ${worst.ref.write ? 'changes rows' : scalarOnly ? 'returns a value computed from rows' : 'returns rows'} of ${tname} for everyone, not just the caller. ` +
          `The function is SECURITY DEFINER, so it runs as its owner and the Row-Level Security policies on ${tname} do not apply; its body never checks auth.uid() / auth.jwt(), ` +
          `so whatever ids the caller passes are trusted. ${worst.level === 'sensitive' ? `${tname} holds private data (${worst.reason}).` : `Review whether ${tname} is meant to be readable by everyone.`} ` +
          `EXECUTE is held by ${[...f.execute].filter((r) => r !== 'service_role').join(', ')} (Postgres grants it to PUBLIC by default and Supabase to anon and authenticated).` +
          (soft ? ` Rated ${GATED_SOFT_RE.test(soft) ? 'info' : 'warning'} because ${soft}; check that this is intended.` : '') +
          (authenticatedOnly && !serverOnlyLockdown ? ' Rated warning because EXECUTE is revoked from PUBLIC and anon, so only signed-in users can call it; make sure every signed-in user may do this.' : '') +
          (internalGuard && !serverOnlyLockdown ? ' Rated info because the body calls an internal guard helper (_req_*, _require_*, *_assert_*, is_admin(), has_role()); check that it raises for callers who are not allowed.' : '') +
          (lockedDown && !serverOnlyLockdown && !internalGuard ? ' Rated info because EXECUTE was revoked from anon and authenticated.' : '') +
          (serverOnlyLockdown ? ' Rated info because EXECUTE was already revoked from PUBLIC and authenticated, so this looks like a server-only function; revoke it from anon too (Supabase grants anon by default).' : ''),
        recommendation:
          `Make it security invoker so RLS applies (alter function ${sig} security invoker;), or keep it definer and filter by the caller inside it (where user_id = (select auth.uid())). ` +
          `If only your server calls it: ${revoke} grant execute on function ${sig} to service_role;`,
      });
      continue;
    }
    const anon = callers.includes('anon');
    // Not a finding to act on: returns void and changes nothing, or only reads public catalogue tables.
    const writesRows = /\b(?:insert\s+into|delete\s+from|truncate|execute)\b|\bupdate\s+[\w."]+\s+set\b/i.test(f.body);
    const refs = bodyRefs(model, f);
    const harmless =
      !writesRows &&
      !refs.some((r) => r.write) &&
      (/^void\b/i.test(f.returns.trim()) ||
        (refs.length > 0 && refs.every((r) => classifyTable(r.table, cfg).level === 'public')) ||
        (refs.length === 0 && touchesNoUserTables(f.body)));
    out.push({
      rule: 'security-definer-exposed',
      title: `SECURITY DEFINER function ${qn(f.schema, f.name)} is callable by ${callers.join(' and ')}`,
      severity: anon && !guarded && !harmless ? 'warning' : 'info',
      file: f.loc.file,
      line: f.loc.line,
      cwe: 'CWE-250',
      object: sig,
      description:
        `${qn(f.schema, f.name)} is in an API-exposed schema, runs with its owner's privileges (SECURITY DEFINER) and ${who(callers)} may EXECUTE it ` +
        `via POST /rest/v1/rpc/${f.name}${guarded ? '. Its body checks the caller (auth.uid() / auth.jwt()), which is the right pattern; make sure every path does.' : ', and its body never checks who is calling.'} ` +
        'Postgres grants EXECUTE on new functions to PUBLIC and Supabase also to anon and authenticated, so revoking from PUBLIC alone is not enough.' +
        (harmless ? ' It changes no rows and returns nothing or only public catalogue data, so this is informational.' : ''),
      recommendation: `If it is only used inside policies or by your server, move it to a schema the API does not expose (e.g. private) or ${revoke} Otherwise make it security invoker where possible.`,
    });
  }
}


// ------------------------------------------------------------------ policies (self-service columns)

const SELF_PRIV_COLUMNS_CRITICAL = /^(?:credits?|credit_balance|credits_remaining|balance|wallet_balance|wallet|coins|role|user_role|app_role|is_admin|is_superuser|is_staff|is_moderator|admin)$/;
const SELF_PRIV_COLUMNS_WARNING = /^(?:plan|tier|subscription_status|subscription_tier|is_premium|is_pro|is_paid|is_verified|verified|permissions|access_level|quota|credits_used)$/;
/** Tables that describe an account (a `role` or `credits` column there is a privilege or a balance; on a messages or alerts table it is just data). */
const ACCOUNT_TABLE_RE = /^(?:profiles?|users?|app_users?|accounts?|members?|memberships?|customers?|wallets?|user_(?:profiles?|settings|credits|accounts?|wallets?|balances?|plans?)|credits?|balances?|subscriptions?|organi[sz]ations?|orgs?|teams?|workspaces?)$/i;
const OWN_ROW_RE = /(?:auth\s*\.\s*uid\s*\(\s*\)\s*\)?\s*=\s*\(?\s*"?(?:\w+\.)?"?(?:id|user_id|owner_id|profile_id)\b)|(?:\b(?:id|user_id|owner_id|profile_id)\b"?\s*=\s*\(?\s*(?:select\s+)?auth\s*\.\s*uid\s*\(\s*\))/i;

function policyChecks(model: DbModel, exposed: Set<string>, out: DeepIssue[]): void {
  for (const t of model.tables.values()) {
    if (!exposed.has(t.schema) || !t.rls || SYSTEM_SCHEMAS.has(t.schema)) continue;
    // Self-service update of a column that carries money or privilege.
    if (t.columns && ACCOUNT_TABLE_RE.test(t.name)) {
      const privCols = [...t.columns].filter((c) => SELF_PRIV_COLUMNS_CRITICAL.test(c) || SELF_PRIV_COLUMNS_WARNING.test(c));
      const beforeUpdateTrigger = [...t.triggers.values()].some((g) => g.events.includes('update') && g.timing.startsWith('before'));
      const columnRestricted = t.columnGrants.some((g) => g.priv === 'update' && (g.role === 'authenticated' || g.role === 'public'));
      if (privCols.length && !beforeUpdateTrigger && !columnRestricted) {
        for (const p of t.policies.values()) {
          if (!p.permissive || !(p.command === 'update' || p.command === 'all')) continue;
          if (!(p.roles.includes('authenticated') || p.roles.includes('public') || p.roles.length === 0)) continue;
          if (!OWN_ROW_RE.test(p.usingText) || /\bor\b/i.test(p.usingText)) continue;
          // A WITH CHECK that names a privileged column (`role = (select role from ...)`) pins it.
          const pinned = privCols.filter((c) => new RegExp(`\\b${c}\\b`, 'i').test(p.checkText));
          const open = privCols.filter((c) => !pinned.includes(c));
          if (!open.length) continue;
          const crit = open.filter((c) => SELF_PRIV_COLUMNS_CRITICAL.test(c));
          out.push({
            rule: 'rls-self-update-privileged-column',
            title: `Users can edit their own ${(crit.length ? crit : open).join(', ')} on ${qn(t.schema, t.name)}`,
            severity: crit.length ? 'critical' : 'warning',
            file: p.loc.file,
            line: p.loc.line,
            cwe: 'CWE-915',
            object: `policy "${p.name}" on ${qn(t.schema, t.name)}`,
            description:
              `The UPDATE policy "${p.name}" on ${qn(t.schema, t.name)} lets a signed-in user change their own row (auth.uid() = id) and does not limit which columns. ` +
              `${qn(t.schema, t.name)} also holds ${open.join(', ')}, so anyone can call the API with their own token and set ${crit.length ? 'their own ' + crit.join(' / ') + ' to any value (free credits, a higher balance, admin rights)' : open.join(' / ') + ' to a plan or flag they have not paid for'}. ` +
              'RLS policies pick rows, not columns, and no column-level grant or BEFORE UPDATE trigger on this table protects those columns.',
            recommendation:
              `Move ${open.join(', ')} to a table users cannot update (only the server writes it), or restrict the columns: revoke update on ${qn(t.schema, t.name)} from authenticated; grant update (<display_name>, <avatar_url>) on ${qn(t.schema, t.name)} to authenticated; ` +
              'or add a BEFORE UPDATE trigger that rejects changes to those columns unless the caller is the service role.',
          });
          break;
        }
      }
    }
  }
}

// ------------------------------------------------------------------ views

function viewChecks(model: DbModel, cfg: RlsProjectConfig, exposed: Set<string>, out: DeepIssue[]): void {
  for (const v of model.views.values()) {
    if (!exposed.has(v.schema) || v.securityInvoker || v.callerScoped) continue;
    const readers = ROLES.filter((r) => v.grants.get(r)?.has('select') || v.grants.get('public')?.has('select'));
    if (!readers.length) continue;
    const protectedSources = v.sources.filter((t) => alive(model, t) && t.rls && !t.forced);
    let worst: { t: TableState; level: Sensitivity; reason: string } | null = null;
    for (const t of protectedSources) {
      const c = classifyTable(t, cfg);
      if (!worst || RANK[c.level] > RANK[worst.level]) worst = { t, level: c.level, reason: c.reason };
    }
    if (!worst || worst.level === 'public') continue;
    out.push(viewIssue(v, readers, worst, viewExposesPrivate(v)));
  }
}

/** The view's select list carries private-looking columns (email, phone, payments, per-user ids on raw rows). */
function viewExposesPrivate(v: ViewState): boolean {
  const o = v.outputs;
  if (o.names.some((n) => columnLooksPrivate(n, true))) return true;
  // `select *` hands over the raw rows of a table that is private by its name or per-user columns.
  if (o.star && !o.aggregate) return true;
  return false;
}

/** Views named as public on purpose: `public_profiles`, `profiles_public`, `public_listing_view`. */
const PUBLIC_VIEW_NAME_RE = /^public_|_public(?:_|$)/i;

function viewIssue(v: ViewState, readers: Role[], worst: { t: TableState; level: Sensitivity; reason: string }, exposesPrivate: boolean): DeepIssue {
  const name = qn(v.schema, v.name);
  const tname = qn(worst.t.schema, worst.t.name);
  return {
    rule: 'view-rls-bypass',
    title: `${v.materialized ? 'Materialized view' : 'View'} ${name} exposes ${tname} without its RLS policies`,
    // A view that lists only plain public-looking columns (no email / phone / address / token / secret / money / per-user id, no `select *`) over a table with RLS is the
    // usual "public profile" pattern; rated info, to check that the columns are meant to be public. A named public view (public_*, *_public) gets the same.
    severity: worst.level === 'sensitive' && exposesPrivate ? 'critical' : !exposesPrivate && (v.outputs.names.length > 0 || PUBLIC_VIEW_NAME_RE.test(v.name)) && !v.outputs.star && !v.outputs.aggregate ? 'info' : 'warning',
    proven: worst.level === 'sensitive' && exposesPrivate && (readers.includes('anon') || !!v.grants.get('public')?.has('select')),
    file: v.loc.file,
    line: v.loc.line,
    cwe: 'CWE-285',
    object: name,
    description:
      `${who(readers)} can read every row of ${tname} through ${name} (GET /rest/v1/${v.name}), even though ${tname} has Row-Level Security. ` +
      (v.materialized
        ? 'A materialized view stores a copy of the rows, taken as its owner, and RLS never applies to it.'
        : 'A view runs its query as the view owner (postgres), who bypasses RLS, unless it is created WITH (security_invoker = true) (Postgres 15+).') +
      ` ${worst.level === 'sensitive' ? `${tname} holds private data (${worst.reason}).` : `Review whether ${tname} is meant to be public.`} This is the final state after replaying the migrations in order.`,
    recommendation: v.materialized
      ? `Move it to a schema the API does not expose (alter materialized view ${name} set schema private;) or revoke select on ${name} from anon, authenticated; and read it from your server.`
      : `alter view ${name} set (security_invoker = true); so the caller's RLS applies (Postgres 15+), or revoke select on ${name} from anon, authenticated;`,
  };
}

// ------------------------------------------------------------------ triggers

const PRIV_TABLE_WORDS = new Set(['role', 'admin', 'permission', 'privilege', 'membership', 'staff', 'moderator', 'superuser', 'acl', 'grant', 'entitlement']);
const PRIV_COLUMN_RE = /^(?:role|roles|user_role|app_role|is_admin|admin|is_superuser|is_staff|is_moderator|permissions|access_level|claims|plan|tier)$/;
const USER_INPUT_RE = /\bnew\s*\.\s*"?(raw_user_meta_data|user_metadata|role|roles|user_role|app_role|is_admin|admin|is_superuser|is_staff|permissions|access_level|plan|tier)"?\b/i;

interface WriteStmt {
  table: string[];
  columns: string[];
  text: string;
  line: number;
  /** Column -> the tokens of the value written to it, when the statement lines them up (INSERT ... VALUES). */
  values?: Map<string, Token[]>;
}

/** Token texts of a parenthesised, comma-separated list starting after `(` at index `k`; returns the items and the index after `)`. */
function listItems(toks: Token[], k: number): { items: Token[][]; end: number } {
  const items: Token[][] = [];
  let depth = 0;
  let cur: Token[] = [];
  let j = k;
  for (; j < toks.length; j++) {
    const t = toks[j]!;
    if (t.type === 'punct' && t.value === '(') depth++;
    if (t.type === 'punct' && t.value === ')') {
      if (depth === 0) break;
      depth--;
    }
    if (depth === 0 && t.type === 'punct' && t.value === ',') {
      items.push(cur);
      cur = [];
      continue;
    }
    cur.push(t);
  }
  items.push(cur);
  return { items, end: j + 1 };
}

/** INSERT / UPDATE statements in a function body, with target, columns written and the whole statement text (an enclosing IF condition counts as input). */
function bodyWrites(f: FunctionState): WriteStmt[] {
  const out: WriteStmt[] = [];
  for (const st of splitStatements(f.body, f.bodyLine - 1)) {
    const toks = st.tokens;
    for (let k = 0; k < toks.length; k++) {
      const t = toks[k]!;
      if (t.type !== 'word') continue;
      if (t.value === 'insert' && toks[k + 1]?.value === 'into') {
        const { parts, end } = nameAt(toks, k + 2);
        if (!parts) continue;
        const cols: string[] = [];
        if (toks[end]?.type === 'punct' && toks[end]!.value === '(') {
          for (let j = end + 1; j < toks.length && !(toks[j]!.type === 'punct' && toks[j]!.value === ')'); j++) {
            const v = identValue(toks[j]);
            if (v) cols.push(v);
          }
        }
        // INSERT INTO t (a, b) VALUES (x, y): pair each column with its value so only the role column's value counts.
        let values: Map<string, Token[]> | undefined;
        let after = end;
        if (cols.length) {
          while (after < toks.length && !(toks[after]!.type === 'punct' && toks[after]!.value === ')')) after++;
          after++;
          if (toks[after]?.type === 'word' && toks[after]!.value === 'values' && toks[after + 1]?.type === 'punct' && toks[after + 1]!.value === '(') {
            const { items } = listItems(toks, after + 2);
            if (items.length === cols.length) values = new Map(cols.map((c, i) => [c.toLowerCase(), items[i]!]));
          }
        }
        out.push({ table: parts, columns: cols, text: st.text, line: st.line, values });
      } else if (t.value === 'update' && !(toks[k - 1]?.type === 'word' && (toks[k - 1]!.value === 'do' || toks[k - 1]!.value === 'for'))) {
        const { parts, end } = nameAt(toks, k + 1);
        if (!parts || toks[end]?.value !== 'set') continue;
        const cols: string[] = [];
        for (let j = end + 1; j < toks.length; j++) {
          const v = identValue(toks[j]);
          if (v && toks[j + 1]?.type === 'op' && toks[j + 1]!.value === '=') cols.push(v);
          if (toks[j]!.type === 'word' && toks[j]!.value === 'where') break;
        }
        out.push({ table: parts, columns: cols, text: st.text, line: st.line });
      }
    }
  }
  return out;
}

function nameAt(toks: Token[], k: number): { parts: string[] | null; end: number } {
  const first = identValue(toks[k]);
  if (!first) return { parts: null, end: k };
  const parts = [first];
  let j = k + 1;
  while (toks[j]?.type === 'punct' && toks[j]!.value === '.' && identValue(toks[j + 1])) {
    parts.push(identValue(toks[j + 1])!);
    j += 2;
  }
  return { parts, end: j };
}

function userCanWrite(t: TableState, events: string[]): Role[] {
  const out: Role[] = [];
  for (const role of ROLES) {
    const ok = events.some((ev) => {
      if (ev !== 'insert' && ev !== 'update') return false;
      if (!hasPrivilege(t, role, ev)) return false;
      if (!t.rls) return true;
      return [...t.policies.values()].some((p: PolicyState) => p.permissive && appliesTo(p, role) && coversCommand(p, ev));
    });
    if (ok) out.push(role);
  }
  return out;
}

function triggerChecks(model: DbModel, exposed: Set<string>, out: DeepIssue[]): void {
  for (const t of model.tables.values()) {
    for (const tr of t.triggers.values()) {
      const f = triggerFunction(model, tr);
      if (!f || !f.securityDefiner) continue;
      const signup = t.schema === 'auth' && t.name === 'users' && tr.events.some((e) => e === 'insert' || e === 'update');
      const writers = signup ? (['anon'] as Role[]) : exposed.has(t.schema) ? userCanWrite(t, tr.events) : [];
      if (!writers.length) continue;
      for (const w of bodyWrites(f)) {
        const target = w.table[w.table.length - 1]!;
        const privTable = words(target).some((x) => PRIV_TABLE_WORDS.has(x));
        const privCols = w.columns.filter((c) => PRIV_COLUMN_RE.test(c.toLowerCase()));
        if (!privTable && !privCols.length) continue;
        // When the values line up with the columns, only input that reaches a privileged column (or any column of a
        // role table) counts: `timezone = new.raw_user_meta_data->>'tz'` next to `role = 'user'` is not an escalation.
        // A value that is a local variable (`_role`) may have been read from the metadata earlier: keep the whole statement.
        const privVals = w.values && !privTable ? privCols.map((c) => w.values!.get(c.toLowerCase()) ?? []) : null;
        const text = (v: Token[]): string => v.map((t) => t.value).join(' ');
        // Traceable: a literal ('user', 1, null, default, 'user'::app_role) or an expression over new.<column>.
        const literal = (v: Token[]): boolean =>
          v.length > 0 && (v[0]!.type === 'string' || v[0]!.type === 'number' || (v.length === 1 && v[0]!.type === 'word' && /^(?:null|true|false|default)$/.test(v[0]!.value)));
        const traceable = privVals?.every((v) => literal(v) || /\bnew\s*\./i.test(text(v)));
        const scope = privVals && traceable ? privVals.map(text).join(' , ') : w.text;
        const m = USER_INPUT_RE.exec(scope);
        if (!m) continue;
        const src = `new.${m[1]!.toLowerCase()}`;
        const tname = qn(t.schema, t.name);
        out.push({
          rule: 'trigger-privilege-escalation',
          title: `Trigger ${tr.name} on ${tname} lets users choose their own role (${w.table.join('.')})`,
          severity: 'critical',
          file: tr.loc.file,
          line: tr.loc.line,
          cwe: 'CWE-269',
          object: `trigger ${tr.name} -> ${qn(f.schema, f.name)}`,
          description:
            `${signup ? 'Anyone who signs up' : who(writers)} can make themselves an admin: trigger ${tr.name} runs ${qn(f.schema, f.name)} on every ${tr.events.join('/').toUpperCase()} of ${tname}, ` +
            `and that SECURITY DEFINER function writes ${src} into ${w.table.join('.')}${privCols.length ? ` (${privCols.join(', ')})` : ''} with its owner's privileges, so RLS on that table does not stop it. ` +
            (signup
              ? `${src} comes from the sign-up request (supabase.auth.signUp({ options: { data: { role: 'admin' } } }) sets raw_user_meta_data), so the caller picks the value.`
              : `${src} is a column the caller writes in the same request.`) +
            ` (function at ${f.loc.file}:${f.loc.line})`,
          recommendation:
            "Never take a role from user-controlled input. Insert a fixed default (e.g. insert into public.user_roles (user_id, role) values (new.id, 'user');) and grant elevated roles only from server code using the service role, " +
            'or read them from new.raw_app_meta_data, which only the service role can set. Also pin the function: set search_path = \'\'.',
        });
        break;
      }
    }
  }
}

// ------------------------------------------------------------------ realtime

function realtimeChecks(model: DbModel, cfg: RlsProjectConfig, exposed: Set<string>, out: DeepIssue[]): void {
  const pub = model.publications.get('supabase_realtime');
  if (!pub) return;
  const members = new Map<TableState, { file: string; line: number }>();
  for (const [t, loc] of pub.tables) if (alive(model, t)) members.set(t, loc);
  if (pub.allTables || pub.schemas.size) {
    for (const t of model.tables.values()) if (!t.stub && (pub.allTables || pub.schemas.has(t.schema)) && !members.has(t)) members.set(t, pub.loc);
  }
  for (const [t, loc] of members) {
    if (!exposed.has(t.schema)) continue;
    const v = classifyTable(t, cfg);
    if (v.level === 'public') continue;
    let why: string | null = null;
    let roles: Role[] = [];
    if (!t.rls) {
      // Never created in these migrations (made in the dashboard or an earlier project): its RLS state is unknown.
      if (t.rlsUncertain || t.stub) continue;
      why = 'it has no Row-Level Security';
      roles = ROLES.filter((r) => hasPrivilege(t, r, 'select'));
    } else {
      const open = openings(model, t).filter((o) => o.cmd === 'select');
      if (open.length) {
        roles = [...new Set(open.map((o) => o.role))];
        why = `its SELECT policy "${open[0]!.policy.name}" is true for every row (${open[0]!.why})`;
      }
    }
    if (!why || !roles.length) continue;
    const name = qn(t.schema, t.name);
    out.push({
      rule: 'realtime-table-exposed',
      title: `Realtime broadcasts every change to ${name} to ${roles.join(' and ')}`,
      severity: v.level === 'sensitive' ? 'critical' : 'warning',
      file: loc.file,
      line: loc.line,
      cwe: 'CWE-200',
      object: name,
      description:
        `${who(roles)} can subscribe to ${name} (supabase.channel(...).on('postgres_changes', { table: '${t.name}' })) and receive every insert and update as it happens, for all users. ` +
        `The table is in the supabase_realtime publication and ${why}; Realtime only filters changes through the subscriber's SELECT policies. ` +
        `${v.level === 'sensitive' ? `${name} holds private data (${v.reason}).` : `Review whether ${name} is meant to be public.`}`,
      recommendation:
        `Give the table an owner-scoped SELECT policy (alter table ${name} enable row level security; create policy "owners read" on ${name} for select to authenticated using ((select auth.uid()) = user_id);), ` +
        `or take it out of Realtime: alter publication supabase_realtime drop table ${name}; and use private Broadcast channels instead.`,
    });
  }
}

// ------------------------------------------------------------------ grants

const WRITE_PRIVS = new Set(['insert', 'update', 'delete', 'truncate']);

function grantChecks(model: DbModel, cfg: RlsProjectConfig, exposed: Set<string>, out: DeepIssue[]): void {
  for (const g of model.grantStatements) {
    const roles = g.roles.filter((r) => r === 'anon' || r === 'public');
    if (!roles.length) continue;
    const writes = g.objects === 'functions' ? g.privs : g.privs.filter((p) => WRITE_PRIVS.has(p));
    if (!writes.length) continue;
    if (g.kind === 'default') {
      // Supabase itself sets these defaults in `public`; repeating them changes nothing.
      const schemas = g.schemas.filter((s) => s !== 'public');
      if (!schemas.length) continue;
      const wide = schemas.includes('*');
      const exposedHit = schemas.filter((s) => exposed.has(s));
      const where = wide ? 'every schema, including private ones' : `schema ${schemas.join(', ')}`;
      out.push({
        rule: 'grant-default-privileges-anon',
        title: `Default privileges give anon ${writes.join('/').toUpperCase()} on every future ${g.objects === 'functions' ? 'function' : 'table'} in ${wide ? 'every schema' : schemas.join(', ')}`,
        severity: wide || exposedHit.length ? 'warning' : 'info',
        file: g.loc.file,
        line: g.loc.line,
        cwe: 'CWE-276',
        object: `default privileges (${where})`,
        description:
          `Every ${g.objects === 'functions' ? 'function' : 'table'} created later in ${where} will automatically be ${g.objects === 'functions' ? 'callable' : 'writable'} by ${roles.includes('public') ? 'every role, including anon' : 'anon'} (no sign-in needed). ` +
          `Nothing protects a new ${g.objects === 'functions' ? 'function' : 'table'} until someone remembers to ${g.objects === 'functions' ? 'revoke EXECUTE' : 'enable RLS'} on it; ` +
          `${exposedHit.length || wide ? 'the schema is served by the Data API.' : 'the schema is not exposed by the Data API today, but would be the moment it is added to [api] schemas.'}`,
        recommendation: `Grant per object instead and remove the default: alter default privileges ${wide ? '' : `in schema ${schemas.join(', ')} `}revoke ${writes.join(', ')} on ${g.objects} from ${roles.join(', ')};`,
      });
      continue;
    }
    // GRANT ... ON ALL TABLES IN SCHEMA s TO anon that re-opens tables an earlier REVOKE locked down.
    const relocked = g.relocked.filter((t) => alive(model, t) && exposed.has(t.schema) && writes.some((p) => hasPrivilege(t, 'anon', p as never)));
    if (!relocked.length) continue;
    const target = relocked.map((t) => qn(t.schema, t.name)).slice(0, 5).join(', ');
    out.push({
      rule: 'grant-all-tables-anon',
      title: `Blanket GRANT gives anon ${writes.join('/').toUpperCase()} back on tables that were locked down (${target})`,
      severity: 'warning',
      file: g.loc.file,
      line: g.loc.line,
      cwe: 'CWE-276',
      object: `grant on all tables in schema ${g.schemas.join(', ')}`,
      description:
        `This GRANT ... ON ALL TABLES IN SCHEMA ${g.schemas.join(', ')} TO ${roles.join(', ')} hands anon (no sign-in) ${writes.join(', ')} on ${target}. ` +
        "An earlier migration revoked anon's privileges on these tables on purpose; this statement silently undoes that, so only RLS now stands between anon and their rows.",
      recommendation: `Grant per table, to the role that needs it (e.g. grant insert, update on public.<table> to authenticated;), and restore the lock-down: revoke ${writes.join(', ')} on ${target} from anon;`,
    });
  }

  for (const t of model.tables.values()) {
    if (!exposed.has(t.schema) || !t.columnGrants.length) continue;
    const opened = t.rls ? openings({ ...model }, { ...t, grants: withColumnSelect(t) }) : [];
    for (const role of ROLES) {
      const canReadRows = !t.rls || opened.some((o) => o.role === role && o.cmd === 'select');
      if (!canReadRows) continue;
      const grants = t.columnGrants.filter((g) => (g.role === role || g.role === 'public') && g.priv === 'select');
      for (const g of grants) {
        const cols = g.columns.map((c) => ({ c, s: columnSensitivity(c) })).filter((x) => x.s);
        if (!cols.length) continue;
        const secret = cols.some((x) => x.s === 'secret');
        const name = qn(t.schema, t.name);
        out.push({
          rule: 'grant-sensitive-column',
          title: `${role} can read ${cols.map((x) => x.c).join(', ')} of every row in ${name}`,
          severity: secret || role === 'anon' ? 'critical' : 'warning',
          file: g.loc.file,
          line: g.loc.line,
          cwe: secret ? 'CWE-522' : 'CWE-359',
          object: `${name} (${cols.map((x) => x.c).join(', ')})`,
          description:
            `${who([role])} can read ${cols.map((x) => `${x.c} (${x.s === 'secret' ? 'a credential' : 'personal data'})`).join(', ')} for all users: ` +
            `this column-level GRANT SELECT includes ${cols.length > 1 ? 'them' : 'it'}, and ${t.rls ? 'a SELECT policy on the table is true for every row' : 'the table has no Row-Level Security'}. ` +
            'Column grants are how Supabase projects hide columns, so a sensitive column in the list defeats the point.',
          recommendation: `revoke select (${cols.map((x) => x.c).join(', ')}) on ${name} from ${role}; and grant only the columns the client needs, or move the private columns to a separate table with an owner-only policy.`,
        });
      }
    }
  }
}

/** The table as if column-level SELECT grants were table-level (to ask whether a role can read rows at all). */
function withColumnSelect(t: TableState): TableState['grants'] {
  const g = new Map([...t.grants].map(([k, v]) => [k, new Set(v)]));
  for (const cg of t.columnGrants) {
    if (cg.priv !== 'select') continue;
    const set = g.get(cg.role) ?? new Set();
    set.add('select');
    g.set(cg.role, set);
  }
  return g;
}

// ------------------------------------------------------------------ entry

export function analyzeSupabaseObjects(model: DbModel, opts: DeepOptions = {}): DeepIssue[] {
  const cfg = opts.config ?? {};
  if (!opts.supabase && !model.rlsUsed) return [];
  const exposed = exposedSet(cfg);
  const out: DeepIssue[] = [];
  const steps: [string, () => void][] = [
    ['storage', () => storageChecks(model, cfg, out)],
    ['functions', () => functionChecks(model, cfg, exposed, out)],
    ['views', () => viewChecks(model, cfg, exposed, out)],
    ['policies', () => policyChecks(model, exposed, out)],
    ['triggers', () => triggerChecks(model, exposed, out)],
    ['realtime', () => realtimeChecks(model, cfg, exposed, out)],
    ['grants', () => grantChecks(model, cfg, exposed, out)],
  ];
  for (const [, run] of steps) run();
  return out.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.rule.localeCompare(b.rule));
}
