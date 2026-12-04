/**
 * server-action-no-auth (CWE-862): a Next.js server action ('use server') that writes to a database but never checks who
 * the caller is. Server actions are public POST endpoints: anyone can call them with any arguments.
 */
import type { Finding } from '../../types';
import { webFinding } from './common';
import { importedNames, isGateName } from '../gateNames';
import { calleeName, chainOf, fnName, isFunctionNode, isJsPath, lineOf, parseCached, rootIdentifier, snippet, stringValue, unwrap, walk, walkShallow, type N } from './taint';

const AUTH_CALL = /(?:^auth$|getAuth|authenticate|authorize|currentUser|current_?user|getUser|getSession|getServerSession|getCurrent\w*|get\w*(?:Identity|User|Session|Account)\w*|requireUser|require\w*(?:User|Auth|Session|Login|Admin|Role)|ensure\w*|assert\w*(?:Auth|User|Login|Session|Admin)|verifySession|verifyAuth|verifyToken|validateRequest|checkAuth|checkSession|checkUser|withAuth|protect|isAuthenticated|isLoggedIn|getToken|session|clerk|getKindeServerSession|useSession|hasPermission|checkPermission|can[A-Z]\w*|isAdmin|requireAdmin|getAuthUser|getMe\b|whoami)/i;
const AUTH_STRING = /unauthori[sz]ed|not\s+(?:logged|signed)\s*in|not\s+authenticated|must\s+be\s+(?:logged|signed)|sign.?in required|login required|forbidden|\/login|\/sign-?in|\/auth\b/i;
export const PUBLIC_NAME = /(?:login|log.?in|sign.?in|sign.?up|signup|register|contact|subscribe|newsletter|waitlist|forgot|reset|confirm|webhook|feedback|oauth|callback|verify|invite|demo|lead|checkout|guest|public|anonymous|submit.?form|request.?access)/i;

const WRITE_METHODS = new Set(['insert', 'update', 'delete', 'upsert', 'create', 'createMany', 'updateMany', 'deleteMany', 'destroy', 'remove', 'insertMany', 'insertOne', 'updateOne', 'deleteOne', 'findOneAndUpdate', 'findOneAndDelete', 'findByIdAndUpdate', 'findByIdAndDelete', 'bulkCreate', 'save', 'replaceOne']);
const DB_ROOTS = /^(?:prisma|db|database|supabase|supabaseAdmin|sb|client|drizzle|knex|pool|sql|kv|redis|firestore|admin|mongo|orm|tx|trx|ctx|em|repo|repository|dbClient|adminClient|serviceClient)$/i;
const NOT_DB = new Set(['Object', 'Array', 'Promise', 'JSON', 'Math', 'Date', 'Number', 'String', 'Reflect', 'Symbol', 'Map', 'Set', 'URL', 'Headers', 'Response', 'Request', 'Error', 'NextResponse', 'FormData', 'Intl', 'Buffer', 'WeakMap', 'process', 'console', 'cookies', 'headers', 'Stripe', 'stripe', 'URLSearchParams', 'Blob', 'File', 'AbortController']);
const SQL_WRITE = /^\s*(?:insert\s+into|update\s+\S+\s+set|delete\s+from|merge\s+into|upsert)/i;

/** First write call in a function body (not descending into nested functions), or null. */
export function findWrite(fn: N): N | null {
  let hit: N | null = null;
  walkShallow(fn.body, (n) => {
    if (hit) return;
    if (n.type === 'TaggedTemplateExpression') {
      const tag = unwrap(n.tag);
      if (tag.type === 'Identifier' && /^sql$/i.test(tag.name) && SQL_WRITE.test(n.quasi.quasis[0]?.value.cooked ?? '')) hit = n;
      return;
    }
    if (n.type !== 'CallExpression') return;
    const callee = unwrap(n.callee);
    if (callee.type !== 'MemberExpression' || callee.computed || callee.property.type !== 'Identifier') {
      return;
    }
    const method = callee.property.name;
    const root = rootIdentifier(callee.object);
    if (/^(?:query|execute|run|exec|raw)$/.test(method) && n.arguments[0]) {
      const text = stringValue(n.arguments[0]) ?? (unwrap(n.arguments[0]).type === 'TemplateLiteral' ? unwrap(n.arguments[0]).quasis[0].value.cooked : null);
      if (text && SQL_WRITE.test(text) && root && !NOT_DB.has(root)) hit = n;
      return;
    }
    if (!WRITE_METHODS.has(method) || !root || NOT_DB.has(root)) return;
    // the receiver chain must look like a data layer
    let viaFrom = false;
    let c: N = unwrap(callee.object);
    for (let i = 0; i < 20 && c; i++) {
      if (c.type === 'CallExpression') {
        const cn = calleeName(c);
        if (cn === 'from' || cn === 'table' || cn === 'collection' || cn === 'doc') viaFrom = true;
        c = unwrap(c.callee);
      } else if (c.type === 'MemberExpression') c = unwrap(c.object);
      else break;
    }
    const ch = chainOf(callee.object);
    const dbRoot = DB_ROOTS.test(root);
    const modelLike = !!ch && /^[A-Z]/.test(root) && ch.length === 1 && method !== 'save' && method !== 'remove';
    if (viaFrom || dbRoot || modelLike) hit = n;
  });
  return hit;
}

export function hasAuth(fn: N): boolean {
  let found = false;
  walk(fn, (n) => {
    if (found) return false;
    if (n.type === 'CallExpression') {
      const name = calleeName(n) ?? '';
      if (AUTH_CALL.test(name)) found = true;
      const callee = unwrap(n.callee);
      const ch = callee.type === 'MemberExpression' ? chainOf(callee) : null;
      if (ch && ch.some((p) => p === 'auth' || /^getUser$|^getSession$/.test(p))) found = true;
      if (name === 'redirect' || name === 'notFound') {
        const a = n.arguments[0] ? stringValue(n.arguments[0]) : null;
        if (a && AUTH_STRING.test(a)) found = true;
      }
    }
    if (n.type === 'StringLiteral' && AUTH_STRING.test(n.value)) found = true;
    if (n.type === 'TemplateLiteral' && n.quasis.some((q: N) => AUTH_STRING.test(q.value.cooked ?? ''))) found = true;
    return undefined;
  });
  return found;
}

/** The action calls an imported helper whose name says it is the caller check (`requireAccess(...)`, `viewerFor(...)`, `requireManager()`). */
export function callsImportedGateAst(fn: N, imported: Set<string>): boolean {
  if (imported.size === 0) return false;
  let found = false;
  walk(fn, (n) => {
    if (found) return false;
    if (n.type === 'CallExpression') {
      const callee = unwrap(n.callee);
      const name = calleeName(n) ?? '';
      const root = callee.type === 'MemberExpression' ? rootIdentifier(callee) : name;
      if (root && imported.has(root) && isGateName(name)) found = true;
    }
    return undefined;
  });
  return found;
}

export function hasDirective(body: N, name: string): boolean {
  return !!body?.directives?.some((d: N) => d.value?.value === name);
}

/** Files whose path says they are public entry points (login, marketing, ...) are not checked. */
export function isPublicActionPath(relPath: string): boolean {
  return /(?:^|\/)\((?:auth|marketing|public)\)\//.test(relPath) || /(?:^|\/)(?:login|signin|sign-in|signup|sign-up|register|auth)\//i.test(relPath);
}

/** Every server action function in a parsed file: function-level 'use server', or exported functions of a 'use server' file. */
export function forEachServerAction(ast: N, cb: (fn: N, name: string | null) => void): void {
  const program = ast.program;
  const fileLevel = hasDirective(program, 'use server');
  walk(program, (n, anc) => {
    if (!isFunctionNode(n) || n.body?.type !== 'BlockStatement') return;
    if (hasDirective(n.body, 'use server')) {
      cb(n, fnName(n, anc));
      return;
    }
    if (!fileLevel) return;
    // file-level: exported functions only
    const parent = anc[anc.length - 1];
    const grand = anc[anc.length - 2];
    if (n.type === 'FunctionDeclaration' && (parent?.type === 'ExportNamedDeclaration' || parent?.type === 'ExportDefaultDeclaration')) cb(n, n.id?.name ?? null);
    else if ((n.type === 'ArrowFunctionExpression' || n.type === 'FunctionExpression') && parent?.type === 'VariableDeclarator' && grand?.type === 'VariableDeclaration' && anc[anc.length - 3]?.type === 'ExportNamedDeclaration') {
      cb(n, parent.id?.name ?? null);
    } else if ((n.type === 'ArrowFunctionExpression' || n.type === 'FunctionExpression') && parent?.type === 'ExportDefaultDeclaration') cb(n, null);
  });
}

export function serverActionJs(relPath: string, source: string): Finding[] {
  if (!isJsPath(relPath)) return [];
  if (!/['"]use server['"]/.test(source)) return [];
  if (isPublicActionPath(relPath)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const out: Finding[] = [];
  const seen = new Set<number>();
  const imported = importedNames(source);

  const check = (fn: N, name: string | null): void => {
    if (!fn.async && fn.type !== 'ArrowFunctionExpression' && fn.type !== 'FunctionDeclaration' && fn.type !== 'FunctionExpression') return;
    if (fn.body.type !== 'BlockStatement') return;
    if (name && PUBLIC_NAME.test(name)) return;
    const write = findWrite(fn);
    if (!write) return;
    if (hasAuth(fn) || callsImportedGateAst(fn, imported)) return;
    const line = lineOf(write);
    if (seen.has(line)) return;
    seen.add(line);
    out.push(serverActionFinding(relPath, line, name, snippet(source, write)));
  };

  forEachServerAction(ast, check);
  return out;
}

export function serverActionFinding(file: string, line: number, name: string | null, evidence: string): Finding {
  return webFinding({
    rule: 'server-action-no-auth',
    title: `Server action${name ? ` ${name}()` : ''} writes data without checking the user`,
    severity: 'warning',
    file,
    line,
    description:
      'Server actions are public HTTP endpoints: anyone can POST to them with any arguments, logged in or not. This action changes data in the database but never checks who is calling it, so an anonymous visitor can create, modify or delete records (often another user\'s, if an id is passed in).',
    recommendation: 'Resolve the session at the top of the action (auth(), getServerSession(), supabase.auth.getUser()), return or redirect when there is no user, and scope the write to that user\'s id instead of an id passed from the client.',
    cwe: 'CWE-862',
    owasp: 'A01:2025',
    evidence,
  });
}
