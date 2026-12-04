/**
 * Auth guards the route graph cannot see, resolved from source text (pure, no I/O):
 *  - a router file that another file mounts behind an auth middleware (`app.use('/api', requireAuth, router)`,
 *    a guard alias passed alongside a router factory, `app.use(authMiddleware)` earlier in the mounting file),
 *    followed up through the files that mount the mounting file;
 *  - in-handler checks done by a helper function (`await getCurrentCustomer()`), resolved one level into the
 *    function's own body (same file or any project file that defines it);
 *  - `if (!session) return / throw / redirect` early exits.
 */
import * as path from 'path';

const EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];

/** Resolve a relative import specifier to a key of `sources`. */
export function resolveImport(from: string, spec: string, sources: Map<string, string>): string | null {
  if (!spec.startsWith('.')) return null;
  const base = path.posix.normalize(path.posix.join(path.posix.dirname(from), spec));
  const stripped = base.replace(/\.(?:[cm]?js|jsx)$/, '');
  const cands = [base, ...EXTS.map((e) => stripped + e), ...EXTS.map((e) => base + e), ...EXTS.map((e) => `${base}/index${e}`)];
  for (const c of cands) if (sources.has(c)) return c;
  return null;
}

// ---- guard names ----

const GUARD_WORDS = new Set(['auth', 'authn', 'authz', 'authenticate', 'authenticated', 'authentication', 'authorize', 'authorise', 'authorized', 'authorised', 'authorization', 'jwt', 'protect', 'protected', 'guard', 'guarded', 'proteger', 'protegido', 'autenticar', 'autenticado', 'autenticacion', 'autorizar', 'autorizado']);
const NOUN_WORDS = new Set(['user', 'session', 'login', 'role', 'roles', 'admin', 'token', 'member', 'permission', 'permissions', 'owner', 'staff', 'principal', 'moderator', 'usuario', 'sesion', 'rol', 'jwt']);
const VERB_WORDS = new Set(['require', 'ensure', 'check', 'verify', 'validate', 'is', 'only', 'assert', 'verificar', 'validar', 'checar', 'exigir']);
const NOT_WORDS = new Set(['router', 'routers', 'route', 'routes', 'routing', 'controller', 'controllers', 'callback', 'limiter', 'limit', 'throttle', 'ratelimit', 'schema', 'validator', 'service', 'services', 'handler', 'handlers', 'context', 'provider', 'config', 'store', 'client', 'model', 'repo', 'repository']);

function words(name: string): string[] {
  return name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[\s_$-]+/)
    .filter(Boolean)
    .map((w) => w.toLowerCase());
}

/** An identifier that names an auth middleware / guard (`requireAuth`, `authenticated`, `verifyJWT`, `ensureLoggedIn`). */
export function looksLikeGuardName(name: string): boolean {
  const w = words(name);
  if (w.length === 0 || w.some((x) => NOT_WORDS.has(x))) return false;
  if (w.some((x) => GUARD_WORDS.has(x))) return true;
  if (w.includes('logged') && w.includes('in')) return true;
  return w.some((x) => VERB_WORDS.has(x)) && w.some((x) => NOUN_WORDS.has(x));
}

// ---- text scanning helpers ----

/** The text with string / template literal contents and comments blanked (same length, so indexes stay valid). */
export function blankStrings(text: string): string {
  let out = '';
  let q = '';
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (q) {
      if (ch === '\\') {
        out += '  ';
        i++;
      } else if (ch === q) {
        q = '';
        out += ch;
      } else out += ch === '\n' ? '\n' : ' ';
    } else if (ch === '"' || ch === "'" || ch === '`') {
      q = ch;
      out += ch;
    } else if (ch === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') {
        out += ' ';
        i++;
      }
      out += '\n';
    } else out += ch;
  }
  return out;
}

/** Identifiers that sit directly in the argument list of the call opened at `open` (paren index), up to `end`, not inside nested parens/brackets/braces. */
function directIdentifiers(blanked: string, open: number, end: number): string[] {
  const out: string[] = [];
  let depth = 0;
  for (let i = open + 1; i < end; i++) {
    const ch = blanked[i]!;
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    else if (depth === 0 && /[A-Za-z_$]/.test(ch) && !/[\w$]/.test(blanked[i - 1] ?? ' ')) {
      const m = /^[A-Za-z_$][\w$]*/.exec(blanked.slice(i, i + 80));
      if (m) {
        out.push(m[0]);
        i += m[0].length - 1;
      }
    }
  }
  return out;
}

/** Index of the `(` of the enclosing `.use(` / `.register(` call around `idx`, climbing out of nested calls and object literals. */
function enclosingUse(blanked: string, idx: number): number {
  let depth = 0;
  for (let j = idx - 1, steps = 0; j >= 0 && steps < 4000; j--, steps++) {
    const ch = blanked[j]!;
    if (ch === ')' || ch === ']' || ch === '}') depth++;
    else if (ch === '(' || ch === '[' || ch === '{') {
      if (depth > 0) depth--;
      else if (ch === '(' && /(?:\.|\b)(?:use|register)\s*$/.test(blanked.slice(Math.max(0, j - 12), j))) return j;
    } else if (ch === ';' && depth === 0) return -1;
  }
  return -1;
}

interface Importer {
  file: string;
  names: string[];
}

const importerCache = new WeakMap<Map<string, string>, Map<string, Importer[]>>();

/** target file -> files that import it (relative imports / requires only) and the local names they bind it to. */
function importIndex(sources: Map<string, string>): Map<string, Importer[]> {
  const cached = importerCache.get(sources);
  if (cached) return cached;
  const index = new Map<string, Importer[]>();
  const add = (from: string, spec: string, names: string[]): void => {
    const target = resolveImport(from, spec, sources);
    if (!target || target === from || names.length === 0) return;
    const list = index.get(target) ?? [];
    const prior = list.find((l) => l.file === from);
    if (prior) prior.names.push(...names);
    else list.push({ file: from, names: [...names] });
    index.set(target, list);
  };
  for (const [file, src] of sources) {
    if (!/\.[cm]?[jt]sx?$/.test(file)) continue;
    for (const m of src.matchAll(/\bimport\s+([\w$\s{},*]+?)\s+from\s+['"](\.[^'"]+)['"]/g)) {
      const names: string[] = [];
      for (const part of m[1]!.split(/[{},]/)) {
        const t = part.trim();
        if (!t || t === 'type') continue;
        const ns = /\*\s*as\s+([\w$]+)/.exec(t);
        const alias = /\bas\s+([\w$]+)$/.exec(t);
        const plain = /^(?:type\s+)?([\w$]+)$/.exec(t);
        const nm = ns?.[1] ?? alias?.[1] ?? plain?.[1];
        if (nm) names.push(nm);
      }
      add(file, m[2]!, names);
    }
    for (const m of src.matchAll(/\b(?:const|let|var)\s+(?:([\w$]+)|\{([^}]*)\})\s*=\s*require\(\s*['"](\.[^'"]+)['"]\s*\)/g)) {
      const names = m[1] ? [m[1]] : (m[2] ?? '').split(',').map((p) => (p.split(':').pop() ?? '').trim()).filter(Boolean);
      add(file, m[3]!, names);
    }
  }
  importerCache.set(sources, index);
  return index;
}

/** `X.use('/p', guard)` / `X.use(guard)` calls before `limit`: [prefix ('' = global), guard name]. */
function earlierGuardUses(src: string, blanked: string, limit: number): { prefix: string }[] {
  const out: { prefix: string }[] = [];
  const re = /\.use\s*\(/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(blanked)) !== null && m.index < limit) {
    const open = m.index + m[0].length - 1;
    let depth = 0;
    let close = -1;
    for (let i = open; i < blanked.length && i < open + 600; i++) {
      const ch = blanked[i]!;
      if (ch === '(') depth++;
      else if (ch === ')' && --depth === 0) {
        close = i;
        break;
      }
    }
    if (close < 0 || close > limit) continue;
    const ids = directIdentifiers(blanked, open, close);
    if (!ids.some(looksLikeGuardName) || ids.some((id) => /routers?$|routes?$|controllers?$/i.test(id))) continue;
    // A call that also mounts a router is a mount, not a bare guard step: handled by the mount scan itself.
    const first = /^\s*(['"`])([^'"`]*)\1/.exec(src.slice(open + 1, close));
    out.push({ prefix: first ? first[2]! : '' });
  }
  return out;
}

/** A global `router.use(<guard>)` / `app.use(<guard>)` earlier in the same file than the 1-based `line`: every route below it is behind the guard. */
export function hasEarlierGuardUse(src: string, line: number): boolean {
  const lines = src.split('\n');
  const limit = lines.slice(0, Math.max(0, line - 1)).join('\n').length;
  return earlierGuardUses(src, blankStrings(src), limit).some((g) => !g.prefix);
}

/** The mount path (first string literal) of the `.use(` call opened at `open`, '' when none. */
function mountPathOf(src: string, open: number): string {
  const m = /^\s*(['"`])([^'"`]*)\1/.exec(src.slice(open + 1, open + 200));
  return m ? m[2]! : '';
}

function usedGuarded(file: string, name: string, src: string, blanked: string, sources: Map<string, string>, depth: number, seen: Set<string>): boolean | null {
  // null = the name is not used as a mounted router in this file
  const re = new RegExp(`(?<![\\w$.])${name.replace(/\$/g, '\\$')}(?![\\w$])`, 'g');
  let any = false;
  let m: RegExpExecArray | null;
  while ((m = re.exec(blanked)) !== null) {
    const lineStart = blanked.lastIndexOf('\n', m.index) + 1;
    const lineEnd = blanked.indexOf('\n', m.index);
    const line = blanked.slice(lineStart, lineEnd < 0 ? undefined : lineEnd);
    if (/^\s*(?:import\b|(?:export\s+)?(?:const|let|var)\s[^=]*=\s*require\b)/.test(line)) continue;
    const open = enclosingUse(blanked, m.index);
    if (open < 0) continue; // referenced outside a mount call (a re-export, a type): ignore
    any = true;
    const direct = directIdentifiers(blanked, open, m.index);
    let guarded = direct.some(looksLikeGuardName);
    if (!guarded) {
      const mountPath = mountPathOf(src, open);
      guarded = earlierGuardUses(src, blanked, open).some((g) => !g.prefix || (mountPath !== '' && mountPath.startsWith(g.prefix)));
    }
    if (!guarded) guarded = mountGuarded(file, sources, depth + 1, seen);
    if (!guarded) return false;
  }
  return any ? true : null;
}

/**
 * Every place that file `target` is mounted (`use` / `register`) sits behind an auth middleware: one in the same call, an
 * earlier global/prefix `use(guard)` in the mounting file, or the mounting file itself being mounted behind one.
 */
export function mountGuarded(target: string, sources: Map<string, string>, depth = 0, seen: Set<string> = new Set()): boolean {
  if (depth > 3 || seen.has(target)) return false;
  seen.add(target);
  try {
    const importers = importIndex(sources).get(target) ?? [];
    let found = false;
    for (const imp of importers) {
      const src = sources.get(imp.file);
      if (!src) continue;
      const blanked = blankStrings(src);
      for (const name of imp.names) {
        const r = usedGuarded(imp.file, name, src, blanked, sources, depth, seen);
        if (r === false) return false;
        if (r === true) found = true;
      }
    }
    return found;
  } finally {
    seen.delete(target);
  }
}

// ---- in-handler checks through helpers ----

const STRONG_CALL_RE =
  /\b((?:(?:guard(?!rail)|protect|authenticate|authorize|authorise)[A-Za-z0-9_]*)|(?:require|ensure|assert|verify|authenticate|authorize|authorise|guard|protect)[A-Za-z0-9_]*(?:Auth|User|Session|Customer|Admin|Role|Permission|Token|Principal|Member|Login|Access|Owner|Staff)[A-Za-z0-9_]*|get(?:Current|Session|Auth|Logged|Signed|Request|Caller|Active)[A-Za-z0-9_]*(?:User|Customer|Member|Principal|Session|Admin|Account)[A-Za-z0-9_]*|(?:require|ensure|assert|verify|authenticate|authorize|check)_[a-z0-9_]*(?:auth|user|session|admin|role|permission|token|member|login)[a-z0-9_]*|get_current_[a-z_]+|exigir[A-Za-z0-9_]*|[a-z][a-z0-9]*_guard|[a-z]\w*Guard|is(?:Internal|Staff|Service|Cron|Admin)?Caller\w*|get(?:Staff|Internal|Service|Admin)?Caller\w*|(?:require|assert|ensure)[A-Z]\w*(?<!Env|Body|Input|Param|Params|Schema|Field|Fields|Config)|verify(?:Jwt|JWT|Caller|Internal|Request|Bearer|Access|Cron|Staff|Admin)\w*)\s*\(/g;
const WEAK_CALL_RE =
  /\b((?:check|validate|with|is|has|can)[A-Za-z0-9_]*(?:Auth|User|Session|Customer|Admin|Role|Permission|Token|Principal|Member|Access|Owner|Tenant|Workspace)[A-Za-z0-9_]*)\s*\(/g;
const ENFORCE_RE = /\bthrow\b|status\s*[:(]\s*40[13]\b|\b40[13]\b|unauthori[sz]ed|forbidden|\bredirect\s*\(|raise\s+HTTPException|\babort\s*\(\s*40[13]/i;
const IDENTITY_RE = /session|\buser\b|token|\bauth\b|auth\(|cookie|header|jwt|principal|getUser|currentUser|customer|bearer|authorization/i;

const GATE_CALL_RE = /(?<![\w$.])([A-Za-z_$][\w$]*)\s*\(/g;
const GATE_WORD_RE = /gate|guard|owned|owner|allowed|permit|authoriz|authoris|authent|session|member|tenant|access/i;
const GATE_NOT_RE = /^(?:create|delete|update|remove|insert|add|list|fetch|send|set|save|upsert|register|invite|count|render|format|build|make|parse|map|load|seed|import|export|sync|reset|clear|destroy|revoke)|(?:Storage|Guardrail)/;
const GATE_FIRST_WORK_RE = /\.(?:from|insert|update|delete|upsert|create|createMany|updateMany|deleteMany|destroy|remove|save|execute|query|rpc)\s*\(|\b(?:prisma|db|supabaseAdmin|sql)\s*[.`(]|\bfetch\s*\(/;

function definitionBody(name: string, file: string, sources: Map<string, string>): string[] {
  const out: string[] = [];
  const esc = name.replace(/\$/g, '\\$');
  const defRe = new RegExp(`(?:\\bfunction\\s*\\*?\\s*${esc}\\s*\\(|\\b(?:const|let|var)\\s+${esc}\\s*(?::[^=]+)?=\\s*(?:async\\s*)?(?:function\\b|\\([^)]*\\)\\s*(?::[^=]+)?=>|[\\w$]+\\s*=>)|\\bdef\\s+${esc}\\s*\\(|\\b${esc}\\s*:\\s*(?:async\\s*)?(?:function|\\())`, 'g');
  const order = [file, ...[...sources.keys()].filter((k) => k !== file)];
  for (const f of order) {
    const src = sources.get(f);
    if (!src || !src.includes(name)) continue;
    defRe.lastIndex = 0;
    const m = defRe.exec(src);
    if (m) out.push(src.slice(m.index, m.index + 1800));
    if (out.length >= 3) break;
  }
  return out;
}

/** `Helper()` is called in the handler. Returns 'guard' (its body enforces identity), 'weak' (a guard-looking name we could not resolve), or null. */
export function helperGuardKind(handler: string, file: string, sources: Map<string, string>, depth = 0): 'guard' | 'weak' | null {
  const text = blankStrings(handler);
  let weak = false;
  const resolvedNo = new Set<string>();
  const checkName = (name: string, strong: boolean): boolean => {
    const bodies = definitionBody(name, file, sources);
    if (bodies.length === 0) return strong;
    resolvedNo.add(name);
    for (const b of bodies) {
      if (ENFORCE_RE.test(b) && IDENTITY_RE.test(b)) return true;
      if (depth < 1 && helperGuardKind(b.slice(b.indexOf('{') >= 0 ? b.indexOf('{') : 0), file, sources, depth + 1) === 'guard') return true;
    }
    return false;
  };
  // Fresh regex objects: `checkName` recurses into this function, and a shared `lastIndex` would loop forever.
  const strong = new RegExp(STRONG_CALL_RE.source, 'g');
  let m: RegExpExecArray | null;
  while ((m = strong.exec(text)) !== null) if (checkName(m[1]!, true)) return 'guard';
  const weakRe = new RegExp(WEAK_CALL_RE.source, 'g');
  while ((m = weakRe.exec(text)) !== null) {
    if (/^(?:getUsers|getAllUsers|isUser|hasUser)$/.test(m[1]!)) continue;
    if (resolvedNo.has(m[1]!)) continue;
    if (checkName(m[1]!, false)) return 'guard';
    if (!resolvedNo.has(m[1]!)) weak = true;
  }
  // A locally named gate (`trainerGate(req)`, `ownedProject(id)`, `requireMember()`, `isAllowed(user)`) called before the handler's first data operation.
  if (!weak) {
    const work = text.search(GATE_FIRST_WORK_RE);
    const head = work < 0 ? text : text.slice(0, work);
    const named = new RegExp(GATE_CALL_RE.source, 'g');
    while ((m = named.exec(head)) !== null) {
      if (!GATE_WORD_RE.test(m[1]!) || resolvedNo.has(m[1]!) || GATE_NOT_RE.test(m[1]!)) continue;
      if (checkName(m[1]!, false)) return 'guard';
      weak = true;
    }
  }
  // an unresolved strong-looking call (helper defined elsewhere / in a package) is a hint, not proof
  return weak ? 'weak' : null;
}

/** `if (!session) return ...` / `if (!user) throw ...` / `if (!userId) redirect(...)`: the handler bails out when nobody is signed in. */
export const IDENTITY_SOURCE_RE =
  /\b(?:getServerSession|getSession|auth\s*\(|getUser|currentUser|getToken|supabase\.auth|useSession|req\.(?:user|session|auth)|ctx\.(?:user|session|state\.user)|c\.get\(\s*['"]user|verifyToken|jwt\.verify|cookies\s*\(\s*\))/;
export const EARLY_EXIT_RE =
  /\bif\s*\(\s*!\s*(?:await\s+)?[\w$.?]*(?:session|user|userId|auth|principal|customer|currentUser|token)\w*\s*(?:\)|\|\||&&)[\s\S]{0,220}?(?:\breturn\b|\bthrow\b|\bredirect\s*\(|\b40[13]\b|unauthori[sz]ed)/i;

/** A Flask `@app.before_request` hook that aborts with 401/403 or redirects when nobody is signed in covers every route of the file. */
export function hasBeforeRequestGuard(src: string): boolean {
  const m = /@\w+\.before_(?:app_)?request[\s\S]{0,700}/.exec(src);
  if (!m) return false;
  return /abort\s*\(\s*40[13]|40[13]\b|redirect\s*\(|unauthori[sz]ed/i.test(m[0]) && /session|current_user|token|authorization|login/i.test(m[0]);
}
