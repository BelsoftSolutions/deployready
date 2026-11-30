/**
 * IDOR in Next.js server actions (CWE-639): an authenticated `'use server'` action loads or changes a record by an id that the
 * caller supplies (function argument or `formData.get('id')`) with the id as the ONLY filter: no owner / user / tenant field in the
 * query and no use of the caller's identity anywhere in the action. The existing `idor-missing-ownership-check` covers URL-routed
 * handlers; this covers actions, which have no URL. Warning by default; critical only for a write on a clearly sensitive table.
 */
import type { Finding } from '../../types';
import { webFinding } from '../web/common';
import { isJsPath, lineOf, parseCached, snippet, unwrap, walk, chainOf, calleeName, isFunctionNode, scopeOf, type N } from '../web/taint';
import { OWNERSHIP_MODEL_RE } from '../idor';

const SENSITIVE = /^(?:users?|accounts?|orders?|payments?|invoices?|messages?|documents?|subscriptions?|transactions?|profiles?|customers?|wallets?|files?|chats?|conversations?|bookings?|reservations?|tickets?|addresses|credentials?)$/i;
const PUBLIC_TABLE = /^(?:products?|posts?|articles?|blogs?|categor(?:y|ies)|tags?|pages?|courses?|lessons?|events?|listings?|recipes?|plans?|faqs?|comments?|reviews?|menus?|stores?)$/i;
const IDENTITY_RE = /\bauth\s*\(\s*\)|\bgetServerSession\s*\(|\bcurrentUser\s*\(|\bgetCurrentUser\s*\(|\bgetUser\s*\(|\bgetSession\s*\(|\bauth\.getUser\s*\(|\brequireUser\s*\(|\brequireAuth\s*\(|\bgetAuthUser\s*\(|\bverifySession\s*\(|\bvalidateRequest\s*\(|\bgetToken\s*\(|\buseSession\b|\bsession\b\s*(?:=|\?\.|\.)/i;
const OWNER_RE = /\b(?:user_?id|owner\w*|author_?id|tenant_?id|org(?:anization)?_?id|account_?id|team_?id|workspace_?id|created_?by|customer_?id|profile_?id|member_?id|company_?id)\b|own(?:er|ership)/i;
const IDENTITY_USE_RE = /\b(?:user|me|currentUser|session|auth|claims|viewer|principal)\s*(?:\?\.|\.)\s*(?:id|_id|sub|uid|email|user\??\.id)\b|\bauth\.uid\s*\(|\bgetUserId\s*\(|\buserId\b/i;
const PERMISSION_RE = /\b(?:can_\w+|can(?:Access|Edit|View|Delete|Update|Manage|Read|Write|Modify)|authori[sz]e|ability|policy|permit|has_?perm\w*|has_?access|check_?access|assert\w*|ensure\w*|require\w*(?:owner|access|permission|role|admin))\w*\s*\(/i;
const ROLE_RE = /\b(?:is_?admin|isAdmin|requireAdmin|role|roles|permissions?|superuser)\b/;
const READ_METHODS = new Set(['findUnique', 'findUniqueOrThrow', 'findFirst', 'findFirstOrThrow']);
const WRITE_METHODS = new Set(['update', 'delete', 'upsert']);
const PRISMA_ROOT = /^(?:prisma|db|database|client|tx|orm)\w*$/i;

function hasUseServer(ast: N, source: string): { file: boolean } {
  const dirs: N[] = ast.program?.directives ?? [];
  return { file: dirs.some((d) => d.value?.value === 'use server') || /^\s*['"]use server['"]/m.test(source.slice(0, 400)) };
}

function actionInputNames(fn: N): Set<string> {
  const names = new Set<string>();
  const sc = scopeOf(fn, []);
  for (const p of sc.params) names.add(p);
  walk(fn.body ?? fn, (n) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init) {
      const i = unwrap(n.init);
      const c = i.type === 'CallExpression' ? chainOf(i.callee) : null;
      if (c && c.length >= 2 && c[c.length - 1] === 'get' && /formData|form|data/i.test(c[0]!)) names.add(n.id.name);
      else if (c && c[c.length - 1] === 'get' && /formData|form/i.test(c.join('.'))) names.add(n.id.name);
    } else if (n.type === 'VariableDeclarator' && n.id.type === 'ObjectPattern' && n.init) {
      // const { id } = parsed / const { id } = await req.json()
      const i = unwrap(n.init);
      if (i.type === 'Identifier' && names.has(i.name)) for (const p of n.id.properties) if (p.type === 'ObjectProperty' && p.value.type === 'Identifier') names.add(p.value.name);
    }
  });
  return names;
}

function isInput(expr: N, names: Set<string>): boolean {
  const x = unwrap(expr);
  if (!x) return false;
  if (x.type === 'Identifier') return names.has(x.name);
  if (x.type === 'CallExpression') {
    const c = unwrap(x.callee);
    if (c.type === 'Identifier' && /^(?:Number|parseInt|String|BigInt|ObjectId)$/.test(c.name)) return x.arguments[0] ? isInput(x.arguments[0], names) : false;
    const ch = chainOf(c);
    if (ch && ch[ch.length - 1] === 'get' && /formData|form/i.test(ch[0]!)) return true;
    return false;
  }
  if (x.type === 'MemberExpression') {
    const ch = chainOf(x);
    return !!ch && names.has(ch[0]!) && ch.length <= 3;
  }
  return false;
}

interface Hit {
  node: N;
  table: string;
  op: 'read' | 'write';
}

/** Prisma-style `prisma.<model>.<method>({ where: { id: <input> } })` whose where has exactly one key. */
function findLookups(fn: N, names: Set<string>): Hit[] {
  const hits: Hit[] = [];
  walk(fn.body ?? fn, (n) => {
    if (n.type !== 'CallExpression') return;
    const callee = unwrap(n.callee);
    if (callee.type !== 'MemberExpression') return;
    const method = calleeName(n);
    if (!method || !(READ_METHODS.has(method) || WRITE_METHODS.has(method))) return;
    const ch = chainOf(callee);
    if (!ch || ch.length < 3 || !PRISMA_ROOT.test(ch[0]!)) return;
    const table = ch[ch.length - 2]!;
    const arg = n.arguments[0] ? unwrap(n.arguments[0]) : null;
    if (!arg || arg.type !== 'ObjectExpression') return;
    const where = arg.properties.find((p: N) => p.type === 'ObjectProperty' && (p.key.name === 'where' || p.key.value === 'where'));
    if (!where) return;
    const w = unwrap(where.value);
    if (w.type !== 'ObjectExpression' || w.properties.length !== 1) return;
    const prop = w.properties[0];
    if (prop.type !== 'ObjectProperty' && prop.type !== 'ObjectMethod') return;
    const key = prop.key.name ?? prop.key.value;
    if (!/^(?:id|_id)$/.test(String(key))) return;
    const valueNode = prop.shorthand ? prop.key : prop.value;
    if (!isInput(valueNode, names)) return;
    hits.push({ node: n, table, op: WRITE_METHODS.has(method) ? 'write' : 'read' });
  });
  return hits;
}

function actionFunctions(ast: N, fileUseServer: boolean): N[] {
  const out: N[] = [];
  walk(ast.program, (n) => {
    if (!isFunctionNode(n)) return;
    const body = n.body;
    const inline = body?.type === 'BlockStatement' && (body.directives ?? []).some((d: N) => d.value?.value === 'use server');
    if (inline) out.push(n);
  });
  if (fileUseServer) {
    for (const stmt of ast.program.body) {
      if (stmt.type === 'ExportNamedDeclaration' && stmt.declaration) {
        const d = stmt.declaration;
        if (d.type === 'FunctionDeclaration') out.push(d);
        else if (d.type === 'VariableDeclaration') for (const v of d.declarations) if (v.init && isFunctionNode(v.init)) out.push(v.init);
      }
    }
  }
  return out;
}

export function idorServerActions(sources: ReadonlyMap<string, string>): Finding[] {
  let ownership = false;
  for (const s of sources.values()) if (OWNERSHIP_MODEL_RE.test(s)) { ownership = true; break; }
  if (!ownership) return [];
  const out: Finding[] = [];
  for (const [relPath, source] of sources) {
    if (!isJsPath(relPath) || !/['"]use server['"]/.test(source) || !/\bwhere\s*:/.test(source)) continue;
    if (/(?:^|\/)(?:admin|dashboard\/admin)\//i.test(relPath)) continue;
    const ast = parseCached(relPath, source);
    if (!ast) continue;
    const { file } = hasUseServer(ast, source);
    for (const fn of actionFunctions(ast, file)) {
      const text = source.slice(fn.start, fn.end);
      if (!IDENTITY_RE.test(text)) continue; // anonymous actions: a missing-auth finding, not an ownership one
      if (ROLE_RE.test(text)) continue;
      const names = actionInputNames(fn);
      const hits = findLookups(fn, names);
      if (hits.length === 0) continue;
      // anything that ties the record to the caller silences the action (even if we cannot prove it is correct)
      let blanked = text;
      for (const nm of names) blanked = blanked.replace(new RegExp(`\\b${nm}\\b`, 'g'), '__in__');
      if (OWNER_RE.test(blanked) || IDENTITY_USE_RE.test(blanked) || PERMISSION_RE.test(blanked)) continue;
      const h = hits[0]!;
      if (PUBLIC_TABLE.test(h.table) && h.op === 'read') continue;
      const sensitive = SENSITIVE.test(h.table);
      out.push(
        webFinding({
          rule: 'idor-missing-ownership-check',
          title: h.op === 'write' ? 'Server action changes a record by a caller-supplied id with no ownership check (IDOR)' : 'Server action loads a record by a caller-supplied id with no ownership check (IDOR)',
          severity: h.op === 'write' && sensitive ? 'critical' : 'warning',
          file: relPath,
          line: lineOf(h.node),
          description: `This server action ${h.op === 'write' ? 'changes or deletes' : 'loads'} a "${h.table}" record using an id that the caller sends, and the id is the only filter. The action knows who is signed in, but nothing compares the record's owner with that user, so any signed-in user can ${h.op === 'write' ? 'change or delete' : 'read'} someone else's record by sending a different id (server actions are public POST endpoints).`,
          recommendation: "Add the caller to the query (where: { id, userId: session.user.id }) or load the record first and return an error when its owner is not the caller. If any signed-in user may reach any record, guard the action with a role check.",
          cwe: 'CWE-639',
          owasp: 'A01:2025',
          evidence: snippet(source, h.node),
        }),
      );
    }
  }
  return out;
}
