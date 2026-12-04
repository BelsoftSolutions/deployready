/**
 * unscoped-list-query (CWE-639): a signed-in list endpoint returns every row of a table (or a whole in-memory collection)
 * that has an owner column, instead of only the caller's rows. Project-level because the owner column usually lives in a
 * model/schema file next to the route, not in the route itself.
 */
import type { Finding } from '../../types';
import { webFinding, pyCode } from './common';
import { isAuthMiddleware } from '../../parser/adapters/authMiddleware';
import { calleeName, chainOf, isFunctionNode, isJsPath, lineOf, parseCached, rootIdentifier, snippet, stringValue, unwrap, walk, type N } from './taint';
import { findPyFunctions, isRouteFunction } from './pyTaint';
import { isTestPath } from '../../utils/pathContext';

const OWNER_WORD = /\b(?:userId|user_id|ownerId|owner_id|owner|tenantId|tenant_id|orgId|org_id|organizationId|accountId|account_id|createdBy|created_by|authorId|author_id|teamId|team_id|workspaceId|workspace_id)\b/;
const ADMIN_WORD = /admin|superuser|is_staff|isStaff|staff_member|moderator/i;
const USER_REF = /\b(?:req\.user|req\.auth|req\.userId|req\.session\.user|req\.session\.userId|res\.locals\.user|ctx\.state\.user|currentUser|getServerSession|getSession|getUser|session\.user|auth\(\))/;
const RESPOND = /^(?:json|send|end|render|status)$/;

export interface UnscopedContext {
  sources: ReadonlyMap<string, string>;
}

function singular(t: string): string[] {
  const base = t.toLowerCase();
  const out = new Set([base, `${base}s`, `${base}es`]);
  if (base.endsWith('s')) out.add(base.slice(0, -1));
  if (base.endsWith('ies')) out.add(`${base.slice(0, -3)}y`);
  return [...out];
}

const AUDIT_ONLY_WORD = /^(?:createdBy|created_by)$/;
const AUDIT_SIBLING = /\b(?:updatedBy|updated_by|modifiedBy|modified_by|lastModifiedBy|last_modified_by)\b/;
const BLOCK_END = /\n(?=class\s|model\s|CREATE\s+TABLE|export\s+(?:const|class|default)|const\s+\w+\s*=\s*(?:pgTable|sqliteTable|mysqlTable|new\s)|@Entity|def\s|module\.exports)/g;

/** The text of one model definition (class / model / table / schema), or null when `re` does not anchor a definition in `s`. */
function definitionBlocks(s: string, variants: string): string[] {
  const anchors = [
    `class\\s+(?:${variants})\\b[^\\n]*`,
    `model\\s+(?:${variants})\\s*\\{`,
    `(?:pgTable|sqliteTable|mysqlTable|mongoose\\.model|model|define|createTable|collection|defineTable)\\s*\\(\\s*['"\`](?:${variants})['"\`]`,
    `CREATE\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?(?:["\`\\[]?\\w+["\`\\]]?\\.)?["\`\\[]?(?:${variants})\\b`,
    `\\b(?:${variants})(?:Schema|Table|Model)?\\s*=\\s*[^;\\n]{0,40}(?:Schema|pgTable|sqliteTable|mysqlTable|defineTable)\\b`,
    `__tablename__\\s*=\\s*['"](?:${variants})['"]`,
  ];
  const out: string[] = [];
  for (const a of anchors) {
    const re = new RegExp(a, 'ig');
    let m: RegExpExecArray | null;
    while ((m = re.exec(s)) !== null) {
      // a python __tablename__ sits inside its class: start at the class line above
      let from = m.index;
      if (/__tablename__/.test(m[0])) from = Math.max(0, s.lastIndexOf('\nclass ', m.index));
      BLOCK_END.lastIndex = Math.max(from + 1, m.index + m[0].length);
      const next = BLOCK_END.exec(s);
      out.push(s.slice(from, Math.min(next ? next.index : s.length, from + 3000)));
      if (out.length > 12) return out;
    }
  }
  return out;
}

function blockHasOwner(block: string): boolean {
  const found = block.match(new RegExp(OWNER_WORD.source, 'g')) ?? [];
  if (found.length === 0) return false;
  // `created_by` next to `updated_by` is an audit trail (ERP / admin tables), not row ownership.
  if (found.every((w) => AUDIT_ONLY_WORD.test(w)) && AUDIT_SIBLING.test(block)) return false;
  return true;
}

/** Python bases of a class header: `class Note(Base, OwnedMixin):` -> Base, OwnedMixin. */
function pyBases(block: string): string[] {
  const m = /^\s*class\s+\w+\s*\(([^)]*)\)/.exec(block);
  return m ? m[1]!.split(',').map((b) => b.trim().replace(/^.*\./, '')).filter((b) => /^[A-Za-z_]\w*$/.test(b) && !/^(?:Model|Base|SQLModel|BaseModel|object|Document|Schema|DeclarativeBase)$/.test(b)) : [];
}

/** Does the model / table behind this token have an owner column: its definition has one, or the project filters it by one elsewhere? */
function ownerFieldNear(token: string, ctx: UnscopedContext, selfPath: string): boolean {
  const variants = singular(token).map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
  const ownerWord = OWNER_WORD.source;
  // `Note.find({ userId })`, `eq(notes.userId, id)`, `prisma.note.findMany({ where: { userId } })`: the project itself filters this model by an owner.
  // Case-sensitive on purpose: a local variable named `item` is not the `Item` model.
  const exact = [token, `${token}s`, `${token}es`, token.replace(/s$/, ''), token.replace(/ies$/, 'y')].filter(Boolean).map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|');
  const usedWithOwner = new RegExp(`\\b(?:${exact})\\s*\\.\\s*(?:${ownerWord})\\b|\\b(?:${exact})\\s*\\.\\s*(?:find\\w*|filter\\w*|query|count|delete\\w*|aggregate)\\s*\\([^)]{0,160}\\b(?:${ownerWord})\\b`);
  const seen = new Set<string>();
  for (const [p, s] of ctx.sources) {
    if (isTestPath(p) && p !== selfPath) continue;
    for (const block of definitionBlocks(s, variants)) {
      if (blockHasOwner(block)) return true;
      for (const base of pyBases(block)) {
        if (seen.has(base)) continue;
        seen.add(base);
        for (const [, s2] of ctx.sources) if (definitionBlocks(s2, base).some(blockHasOwner)) return true;
      }
    }
    if (usedWithOwner.test(s)) return true;
  }
  return false;
}

interface Hit {
  node: N;
  line: number;
  token: string;
  what: string;
}

function emptyObject(n: N | undefined): boolean {
  if (!n) return true;
  const x = unwrap(n);
  return x.type === 'ObjectExpression' && x.properties.length === 0;
}

function hasKey(obj: N, key: string): boolean {
  const x = unwrap(obj);
  return x.type === 'ObjectExpression' && x.properties.some((p: N) => (p.type === 'ObjectProperty' || p.type === 'ObjectMethod') && ((p.key.type === 'Identifier' && p.key.name === key) || (p.key.type === 'StringLiteral' && p.key.value === key)));
}

/** Unfiltered list reads inside a handler body. */
function findListReads(handler: N, program: N, source: string): Hit[] {
  const hits: Hit[] = [];
  const topLevel = new Map<string, N>();
  for (const st of program.program.body) {
    const decl = st.type === 'ExportNamedDeclaration' ? st.declaration : st;
    if (decl?.type === 'VariableDeclaration') for (const d of decl.declarations) if (d.id.type === 'Identifier' && d.init) topLevel.set(d.id.name, unwrap(d.init));
  }
  walk(handler.body, (n, anc) => {
    if (n.type !== 'CallExpression') return;
    const callee = unwrap(n.callee);
    const name = calleeName(n) ?? '';
    if (callee.type === 'MemberExpression' && !callee.computed) {
      const recvChain = chainOf(callee.object);
      const root = rootIdentifier(callee.object) ?? '';
      const arg0 = n.arguments[0];
      // Mongoose / generic ODM: Model.find() / Model.find({})
      if (name === 'find' && recvChain && recvChain.length <= 3 && (/^[A-Z]/.test(root) || /(?:Model|Col|Collection|collection)$/.test(recvChain[recvChain.length - 1]!)) && n.arguments.length <= 2 && (n.arguments.length === 0 || emptyObject(arg0)) && root !== 'Array' && root !== 'Object') {
        hits.push({ node: n, line: lineOf(n), token: recvChain[recvChain.length - 1]!, what: snippet(source, n) });
      } else if (name === 'findAll' && recvChain && /^[A-Z]/.test(root) && (n.arguments.length === 0 || (unwrap(arg0).type === 'ObjectExpression' && !hasKey(arg0, 'where')))) {
        hits.push({ node: n, line: lineOf(n), token: root, what: snippet(source, n) });
      } else if (name === 'findMany' && recvChain && recvChain.length >= 2 && (n.arguments.length === 0 || (unwrap(arg0).type === 'ObjectExpression' && !hasKey(arg0, 'where')))) {
        hits.push({ node: n, line: lineOf(n), token: recvChain[recvChain.length - 1]!, what: snippet(source, n) });
      } else if (name === 'from' && /^(?:db|database|drizzle|tx)$/.test(root) && n.arguments[0]) {
        // db.select().from(table) with no .where later in the chain
        let cur: N = n;
        let hasWhere = false;
        for (let i = anc.length - 1; i >= 0; i--) {
          const p = anc[i];
          if (p.type === 'MemberExpression' && p.object === cur) {
            if (p.property?.name === 'where') hasWhere = true;
            cur = p;
          } else if (p.type === 'CallExpression' && p.callee === cur) cur = p;
          else if (p.type === 'AwaitExpression' || p.type === 'TSAsExpression') cur = p;
          else break;
        }
        const tbl = unwrap(n.arguments[0]);
        if (!hasWhere && tbl.type === 'Identifier') hits.push({ node: n, line: lineOf(n), token: tbl.name, what: snippet(source, n) });
      } else if (/^(?:query|all|execute|prepare|raw|any|many|manyOrNone|get)$/.test(name) && arg0) {
        const sql = stringValue(arg0) ?? (unwrap(arg0).type === 'TemplateLiteral' ? unwrap(arg0).quasis.map((q: N) => q.value.cooked).join(' ') : null);
        const t = sql ? bareSelect(sql) : null;
        if (t) hits.push({ node: n, line: lineOf(n), token: t, what: snippet(source, n) });
      }
    }
    // respond with a whole module-level collection: res.json(notes)
    if (callee.type === 'MemberExpression' && RESPOND.test(name) && n.arguments.length === 1) {
      const a = unwrap(n.arguments[0]);
      if (a.type === 'Identifier') {
        const init = topLevel.get(a.name);
        if (init?.type === 'ArrayExpression' && !scopeShadows(a.name, anc)) {
          const ownerKeys = init.elements.some((e: N) => e?.type === 'ObjectExpression' && e.properties.some((p: N) => p.key && OWNER_WORD.test(p.key.name ?? p.key.value ?? '')));
          const mentioned = new RegExp(`\\b${a.name}\\b[^\\n]{0,120}\\b(?:owner|userId|user_id|ownerId)\\b|\\b(?:owner|userId|user_id|ownerId)\\b[^\\n]{0,120}\\b${a.name}\\b`).test(source);
          if (ownerKeys || mentioned) hits.push({ node: n, line: lineOf(n), token: a.name, what: `${snippet(source, n)} (whole in-memory collection)` });
        }
      }
    }
  });
  return hits;
}

function scopeShadows(name: string, anc: N[]): boolean {
  for (let i = anc.length - 1; i >= 0; i--) {
    const a = anc[i];
    if (isFunctionNode(a) && a.params.some((p: N) => p.type === 'Identifier' && p.name === name)) return true;
  }
  return false;
}

function bareSelect(sql: string): string | null {
  const s = sql.trim();
  const m = /^select\b[\s\S]*?\bfrom\s+["`[]?(\w+)["`\]]?\s*(?:order\s+by[^;]*|limit\s+\d+[^;]*)*;?\s*$/i.exec(s);
  if (!m) return null;
  if (/\bwhere\b|\bjoin\b|\bgroup\s+by\b|\bcount\s*\(|\$\{|\?|\$\d/i.test(s)) return null;
  return m[1]!;
}

function isHandlerAuthenticated(handlerSrc: string, middlewares: N[]): boolean {
  if (middlewares.some((m) => isAuthMiddleware(m))) return true;
  return USER_REF.test(handlerSrc);
}

export function unscopedJs(relPath: string, source: string, ctx: UnscopedContext): Finding[] {
  if (!isJsPath(relPath) || isTestPath(relPath)) return [];
  if (!/\.(?:get|route)\s*\(|export\s+(?:async\s+)?(?:function|const)\s+GET\b/.test(source)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const out: Finding[] = [];
  const seen = new Set<number>();

  const consider = (handler: N, middlewares: N[], routePath: string): void => {
    if (/admin/i.test(routePath)) return;
    const text = source.slice(handler.start, handler.end);
    if (ADMIN_WORD.test(text) || middlewares.some((m) => ADMIN_WORD.test(source.slice(m.start, m.end)))) return;
    if (OWNER_WORD.test(text)) return;
    if (!isHandlerAuthenticated(text, middlewares)) return;
    for (const hit of findListReads(handler, ast, source)) {
      if (!hit.what.includes('in-memory') && !ownerFieldNear(hit.token, ctx, relPath)) continue;
      if (seen.has(hit.line)) continue;
      seen.add(hit.line);
      out.push(
        webFinding({
          rule: 'unscoped-list-query',
          title: "Signed-in list endpoint returns every user's records",
          severity: 'warning',
          file: relPath,
          line: hit.line,
          description: `This endpoint requires a signed-in user but reads the whole ${hit.token} collection without filtering by the caller (${routePath || 'GET handler'}). Any logged-in user receives every other user's records, which the data model marks as owned (it has an owner / user id field).`,
          recommendation: 'Filter by the authenticated user\'s id (for example Model.find({ owner: req.user.id }) or where: { userId }), or rely on row-level security, and keep unfiltered listing for admin-only routes.',
          cwe: 'CWE-639',
          owasp: 'A01:2025',
          evidence: hit.what,
        }),
      );
    }
  };

  walk(ast.program, (n, anc) => {
    // app.get('/x', mw, handler) and router.route('/x').get(handler)
    if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression' && !n.callee.computed && n.callee.property.name === 'get') {
      const recv = unwrap(n.callee.object);
      let path = n.arguments[0] ? stringValue(n.arguments[0]) : null;
      let args: N[] = n.arguments.slice(1);
      if (recv.type === 'CallExpression' && calleeName(recv) === 'route') {
        path = recv.arguments[0] ? stringValue(recv.arguments[0]) : null;
        args = n.arguments;
      }
      if (path === null || !path.startsWith('/')) return;
      const handler = [...args].reverse().find((a) => isFunctionNode(unwrap(a)));
      if (!handler) return;
      const mws = args.filter((a) => a !== handler);
      consider(unwrap(handler), mws, path);
    }
    // Next.js route handler: export async function GET()
    if (n.type === 'ExportNamedDeclaration' && /(?:^|\/)route\.[jt]sx?$/.test(relPath)) {
      const d = n.declaration;
      let fn: N = null;
      if (d?.type === 'FunctionDeclaration' && d.id?.name === 'GET') fn = d;
      else if (d?.type === 'VariableDeclaration') {
        const dd = d.declarations.find((x: N) => x.id.name === 'GET');
        if (dd && isFunctionNode(unwrap(dd.init))) fn = unwrap(dd.init);
      }
      if (fn) consider(fn, [], relPath);
    }
    void anc;
  });
  return out;
}

// ---------------------------------------------------------------------------------------------------------
// Python
// ---------------------------------------------------------------------------------------------------------

const PY_AUTH_PARAM = /\b(?:current_user|CurrentUser|get_current_user|get_current_active_user|oauth2_scheme|get_current_\w*user\w*|require_user|HTTPBearer|token\s*:)/;
const PY_AUTH_DECORATOR = /^@\s*(?:login_required|jwt_required|auth_required|permission_required|require_auth|token_required|authenticated|requires_auth|\w+\.login_required|jwt_required\(.*\))/;
const PY_AUTH_BODY = /\b(?:current_user|request\.user|g\.user|get_jwt_identity\s*\(|get_current_user|session\[['"]user)/;

interface PyHit {
  line: number;
  token: string;
  what: string;
}

export function unscopedPython(relPath: string, source: string, lines: string[], ctx: UnscopedContext): Finding[] {
  if (!/\.py$/i.test(relPath) || isTestPath(relPath)) return [];
  const out: Finding[] = [];
  for (const fn of findPyFunctions(lines)) {
    const isRoute = isRouteFunction(fn) || fn.decorators.some((d) => PY_AUTH_DECORATOR.test(d));
    if (!isRoute) continue;
    if (fn.decorators.some((d) => /\.(?:post|put|patch|delete)\s*\(/.test(d))) continue;
    if (fn.decorators.some((d) => /\.route\s*\(/.test(d)) && fn.decorators.some((d) => /methods\s*=\s*\[[^\]]*['"](?:POST|PUT|PATCH|DELETE)/i.test(d)) && !fn.decorators.some((d) => /methods\s*=\s*\[[^\]]*['"]GET/i.test(d))) continue;
    const body = lines.slice(fn.defLine + 1, fn.endLine + 1).map(pyCode).join('\n');
    const header = `${fn.decorators.join(' ')} ${fn.params} ${fn.name}`;
    if (ADMIN_WORD.test(body) || ADMIN_WORD.test(header) || OWNER_WORD.test(body)) continue;
    const authed = PY_AUTH_PARAM.test(fn.params) || fn.decorators.some((d) => PY_AUTH_DECORATOR.test(d) || /dependencies\s*=.*(?:auth|user|token)/i.test(d)) || PY_AUTH_BODY.test(body);
    if (!authed) continue;
    const hits: PyHit[] = [];
    for (let i = fn.defLine + 1; i <= fn.endLine; i++) {
      const code = pyCode(lines[i]!);
      let m: RegExpExecArray | null;
      if ((m = /\b(?:session|db|s)\.query\(\s*(\w+)\s*\)([^\n]*)/.exec(code)) && !/\.(?:filter|filter_by|where)\b/.test(m[2]!) && /\.(?:all|limit|order_by|offset)\b/.test(m[2]!)) hits.push({ line: i, token: m[1]!, what: code.trim() });
      else if ((m = /\b(\w+)\.query\.(?:all|order_by|limit)\b([^\n]*)/.exec(code)) && !/\.(?:filter|filter_by|where)\b/.test(code) && /^[A-Z]/.test(m[1]!)) hits.push({ line: i, token: m[1]!, what: code.trim() });
      else if ((m = /\bselect\(\s*([A-Z]\w*)\s*\)([^\n]*)/.exec(code)) && !/\.where\b/.test(m[2]!) && !/\.where\b/.test(body) && !/\.(?:filter_by|filter)\s*\(/.test(lines.slice(i, i + 6).map(pyCode).join(' '))) hits.push({ line: i, token: m[1]!, what: code.trim() });
      else if ((m = /\b([A-Z]\w*)\.objects\.all\(\)/.exec(code))) hits.push({ line: i, token: m[1]!, what: code.trim() });
      else if ((m = /["'`]\s*(select\b[^"'`]*)["'`]/i.exec(code))) {
        const t = bareSelect(m[1]!);
        if (t) hits.push({ line: i, token: t, what: code.trim() });
      }
    }
    for (const h of hits) {
      if (!ownerFieldNear(h.token, ctx, relPath)) continue;
      out.push(
        webFinding({
          rule: 'unscoped-list-query',
          title: "Signed-in list endpoint returns every user's records",
          severity: 'warning',
          file: relPath,
          line: h.line + 1,
          description: `This endpoint requires a signed-in user but reads every ${h.token} row without filtering by the caller. Any logged-in user receives every other user's records; the model has an owner / user id field.`,
          recommendation: 'Filter the query by the authenticated user (for example .where(Model.owner_id == current_user.id) or .filter_by(user_id=current_user.id)), and keep unfiltered listing for admin-only routes.',
          cwe: 'CWE-639',
          owasp: 'A01:2025',
          evidence: h.what,
        }),
      );
    }
  }
  return out;
}
