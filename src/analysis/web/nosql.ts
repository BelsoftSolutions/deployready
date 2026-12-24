/**
 * nosql-injection (CWE-943).
 *  (a) MongoDB `$where` with a string built from a variable: server-side JavaScript injection (critical; info when
 *      every interpolated value is a numeric cast: safe today, fragile).
 *  (b) find/update/delete filters taken straight from req.body / req.query (or a field of them) in a project that uses
 *      MongoDB: `{ "$ne": null }` operator injection (warning), unless a sanitizer is used or the value is cast.
 */
import type { Finding } from '../../types';
import { webFinding } from './common';
import { chainOf, isFunctionNode, isJsPath, isTainted, lineOf, parseCached, rootIdentifier, scopeChain, snippet, stringValue, unwrap, walk, type N, type Scope } from './taint';

const FILTER_METHODS = new Set(['find', 'findOne', 'findOneAndUpdate', 'findOneAndDelete', 'findOneAndReplace', 'updateOne', 'updateMany', 'deleteOne', 'deleteMany', 'countDocuments', 'count', 'replaceOne', 'remove', 'update', 'distinct']);
const MONGO_IMPORT = /(?:require\(\s*|from\s+)['"](?:mongoose|mongodb|monk|mongojs|mongoskin|mongoist|marsdb|nedb|@seald-io\/nedb|@typegoose\/typegoose|mongodb-memory-server)['"]/;
const SANITIZER = /mongo-?sanitize|mongoSanitize|sanitize-mongo/i;
const MONGO_RECEIVER_SUFFIX = /(?:col|collection|model|schema|db)$/i;
const MONGO_RECEIVER = (name: string): boolean => MONGO_RECEIVER_SUFFIX.test(name) || /^[A-Z]/.test(name);

export function projectUsesMongo(sources: ReadonlyMap<string, string>): boolean {
  for (const [p, s] of sources) if (isJsPath(p) && MONGO_IMPORT.test(s)) return true;
  return false;
}

export function projectSanitizesMongo(sources: ReadonlyMap<string, string>): boolean {
  for (const [p, s] of sources) if ((isJsPath(p) || /package\.json$/.test(p)) && SANITIZER.test(s)) return true;
  return false;
}

function isNumericCast(expr: N, chain: Scope[], depth = 0): boolean {
  const x = unwrap(expr);
  if (!x || depth > 6) return false;
  if (x.type === 'NumericLiteral' || x.type === 'StringLiteral' || x.type === 'BooleanLiteral') return true;
  if (x.type === 'CallExpression') {
    const c = unwrap(x.callee);
    if (c.type === 'Identifier' && /^(?:Number|parseInt|parseFloat|BigInt)$/.test(c.name)) return true;
    const ch = chainOf(c)?.join('.');
    if (ch && /^(?:Number\.parseInt|Number\.parseFloat|Math\.\w+)$/.test(ch)) return true;
    return false;
  }
  if (x.type === 'Identifier') {
    for (const s of chain) {
      const inits = s.bindings.get(x.name);
      if (inits) return inits.every((i) => isNumericCast(i, chain, depth + 1));
      if (s.params.has(x.name)) return false;
    }
    return false;
  }
  if (x.type === 'BinaryExpression' && /^[-*/%]$/.test(x.operator)) return true;
  if (x.type === 'ConditionalExpression') return isNumericCast(x.consequent, chain, depth + 1) && isNumericCast(x.alternate, chain, depth + 1);
  return false;
}

function interpolations(expr: N): N[] | null {
  const x = unwrap(expr);
  if (x.type === 'TemplateLiteral') return x.expressions.length ? x.expressions : null;
  if (x.type === 'BinaryExpression' && x.operator === '+') {
    const parts: N[] = [];
    const go = (n: N): void => {
      const u = unwrap(n);
      if (u.type === 'BinaryExpression' && u.operator === '+') {
        go(u.left);
        go(u.right);
      } else if (stringValue(u) === null && u.type !== 'NumericLiteral') parts.push(u);
    };
    go(x);
    return parts.length ? parts : null;
  }
  if (x.type === 'CallExpression' && x.callee.type === 'MemberExpression' && x.callee.property?.name === 'concat') {
    const parts = x.arguments.filter((a: N) => stringValue(a) === null);
    return parts.length ? parts : null;
  }
  return null;
}

function keyName(p: N): string | null {
  if (p.type !== 'ObjectProperty') return null;
  if (p.key.type === 'Identifier') return p.computed ? null : p.key.name;
  if (p.key.type === 'StringLiteral') return p.key.value;
  return null;
}

export function nosqlJs(relPath: string, source: string, ctx: { mongo: boolean; sanitized: boolean }): Finding[] {
  if (!isJsPath(relPath)) return [];
  if (!NOSQL_PREFILTER.test(source)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const out: Finding[] = [];
  const seen = new Set<number>();
  const reported = new Set<N>();
  walk(ast.program, (n, ancestors) => {
    // (a) $where
    if (n.type === 'ObjectProperty' && keyName(n) === '$where') {
      const parts = interpolations(n.value);
      if (!parts) return;
      const chain = scopeChain(ancestors, ast);
      const dynamic = parts.filter((e) => !isConstantish(e, chain));
      if (dynamic.length === 0) return;
      const numeric = dynamic.every((e) => isNumericCast(e, chain));
      const line = lineOf(n);
      if (seen.has(line)) return;
      seen.add(line);
      out.push(
        webFinding({
          rule: 'nosql-injection',
          title: numeric ? 'MongoDB $where built from a variable (numeric cast)' : 'NoSQL injection: MongoDB $where built from a variable',
          severity: numeric ? 'info' : 'critical',
          file: relPath,
          line,
          description: numeric
            ? '$where runs a JavaScript string inside the database. The interpolated values are cast to numbers here, which is safe today, but the string is fragile and one removed cast away from server-side JavaScript injection.'
            : '$where runs a JavaScript string inside the database. A string built from a variable lets an attacker inject code (for example `0; while(true){}` or `\' || true || \'`) to dump other users\' records or hang the database.',
          recommendation: 'Do not use $where with built strings. Use normal query operators ({ field: value }, $expr) with the value passed as data, and cast ids and numbers (Number(x), ObjectId(x)) before querying.',
          cwe: 'CWE-943',
          owasp: 'A05:2025',
          evidence: snippet(source, n),
        }),
      );
      return;
    }
    // (b) operator injection
    if (!ctx.mongo || ctx.sanitized) return;
    const reason = nosqlFilterReason(n, ancestors, ast);
    if (!reason) return;
    const line = lineOf(n);
    const fnNode = [...ancestors].reverse().find((a) => isFunctionNode(a));
    if (seen.has(line) || (fnNode && reported.has(fnNode))) return;
    if (fnNode) reported.add(fnNode);
    seen.add(line);
    out.push(nosqlOperatorFinding(relPath, line, reason, snippet(source, n)));
  });
  return out;
}

export const NOSQL_PREFILTER = /\$where|\.(?:find|findOne|update|updateOne|updateMany|deleteOne|deleteMany|remove|count|countDocuments|replaceOne|findOneAnd\w+|distinct)\s*\(/;

export function nosqlOperatorFinding(file: string, line: number, reason: string, evidence: string): Finding {
  return webFinding({
    rule: 'nosql-injection',
    title: 'NoSQL operator injection: request data used directly in a query filter',
    severity: 'warning',
    file,
    line,
    description: `A MongoDB filter is built so that ${reason}. With JSON bodies or qs-style query strings an attacker can send { "$ne": null } or { "$gt": "" } instead of a string, matching other users' records or bypassing a login check.`,
    recommendation: 'Cast request values to the expected type before querying (String(x), Number(x), ObjectId), validate the body with zod/joi, or add express-mongo-sanitize.',
    cwe: 'CWE-943',
    owasp: 'A05:2025',
    evidence,
  });
}

/**
 * Is `n` a MongoDB filter call (`col.findOne(filter)`) whose filter carries request-controlled objects under `chain`?
 * Returns the reason text, or null. Reusable sink matcher: the cross-file flow check calls it with a scope chain where
 * one parameter is tainted. The caller decides whether the project uses MongoDB / a sanitizer.
 */
export function nosqlFilterReason(n: N, ancestors: N[], ast: N, chainIn?: Scope[]): string | null {
  if (n.type !== 'CallExpression') return null;
  const callee = unwrap(n.callee);
  if (callee.type !== 'MemberExpression' || callee.computed || callee.property.type !== 'Identifier') return null;
  if (!FILTER_METHODS.has(callee.property.name)) return null;
  const recv = chainOf(callee.object);
  const recvName = recv ? recv[recv.length - 1]! : unwrap(callee.object).type === 'CallExpression' && unwrap(callee.object).callee.property?.name === 'collection' ? 'collection' : '';
  if (!recvName || !MONGO_RECEIVER(recvName)) return null;
  const filter = n.arguments[0] ? unwrap(n.arguments[0]) : null;
  if (!filter || isFunctionNode(filter)) return null;
  const chain = chainIn ?? scopeChain(ancestors, ast);
  let reason: string | null = null;
  if (isTainted(filter, chain, { objectish: true }) && filter.type !== 'ObjectExpression') reason = 'the whole filter comes from the request';
  else if (filter.type === 'ObjectExpression') {
    for (const p of filter.properties) {
      if (p.type === 'SpreadElement' && isTainted(p.argument, chain, { objectish: true })) reason = 'the filter spreads request data';
      else if (p.type === 'ObjectProperty' && !p.computed) {
        const v = unwrap(p.value);
        if (v.type !== 'ObjectExpression' && isTainted(v, chain, { objectish: true }) && !typeChecked(v, ancestors, chain)) reason = `the "${keyName(p) ?? 'field'}" value is taken from the request without a type check`;
      }
      if (reason) break;
    }
  }
  if (!reason) return null;
  // `{ _id: req.body.id, author: user.email }`: another condition pins the query to the caller
  if (filter.type === 'ObjectExpression' && filter.properties.some((p: N) => p.type === 'ObjectProperty' && !p.computed && isCallerScope(unwrap(p.value), chain))) return null;
  return reason;
}

function isConstantish(e: N, chain: Scope[]): boolean {
  const x = unwrap(e);
  if (x.type === 'StringLiteral' || x.type === 'NumericLiteral' || x.type === 'BooleanLiteral') return true;
  if (x.type === 'Identifier') {
    for (const s of chain) {
      const inits = s.bindings.get(x.name);
      if (inits) return inits.length === 1 && isConstantish(inits[0], chain);
      if (s.params.has(x.name)) return false;
    }
  }
  return false;
}

/** `typeof x === 'string'` somewhere in the function around the call, or a Number/String cast, counts as a type check. */
export function typeChecked(value: N, ancestors: N[], chain: Scope[]): boolean {
  void value;
  void chain;
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const a = ancestors[i];
    if (!isFunctionNode(a)) continue;
    let found = false;
    // `router.post('/x', validate(schema), async (req, res) => ...)`: a schema validator (zod / yup / joi / celebrate) runs before the handler.
    const parent = ancestors[i - 1];
    if (parent && (parent.type === 'CallExpression' || parent.type === 'OptionalCallExpression') && parent.arguments.includes(a)) {
      for (const arg of parent.arguments as N[]) {
        if (arg === a) continue;
        const u = unwrap(arg);
        const name = u.type === 'CallExpression' ? (chainOf(unwrap(u.callee))?.join('.') ?? '') : u.type === 'Identifier' ? u.name : '';
        if (/^(?:validate\w*|celebrate|zValidator|\w*[Vv]alidat\w*|validateRequest|validateBody|checkSchema|body|query|param)$/.test(name.split('.').pop()!) && /validat|celebrate|zValidator|checkSchema/i.test(name)) found = true;
      }
    }
    if (found) return true;
    walk(a.body, (n) => {
      // zod / yup / joi parse the body into the declared types: `schema.parse(req.body)`, `.safeParse(`, `.validateSync(`, `.validateAsync(`
      if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression' && /^(?:parse|safeParse|parseAsync|safeParseAsync|validate|validateSync|validateAsync|cast)$/.test(n.callee.property?.name ?? '')) found = true;
      if (n.type === 'UnaryExpression' && n.operator === 'typeof') found = true;
      if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression' && /^(?:isString|isObject|isPlainObject)$/.test(n.callee.property?.name ?? '')) found = true;
      return found ? false : undefined;
    });
    return found;
  }
  return false;
}

/** A filter value that comes from the signed-in user rather than the request (`user.data.email`, `req.user.id`). */
function isCallerScope(v: N, chain: Scope[]): boolean {
  if (v.type !== 'MemberExpression' && v.type !== 'Identifier' && v.type !== 'CallExpression') return false;
  if (isTainted(v, chain)) return false;
  const root = rootIdentifier(v);
  const text = chainOf(v)?.join('.') ?? (root ?? '');
  return /(?:^|\.)(?:user|currentUser|session|auth|me|account|owner|tenant)\b/i.test(text);
}
