/**
 * Taint-lite for JS/TS: which expressions inside one handler are (built from) request input.
 * Same-function only; a call result is NOT tainted unless the call is a plain numeric/string
 * conversion, so `PRICES[req.body.id]`, `await db.price.find(id)` and `schema.parse(body)` are
 * treated as server-side lookups.
 */
import { calleePath, isFunction, keyName, propName, unwrap, walk, type Node } from './ast';

const REQ_ROOTS = new Set(['req', 'request', '_req']);
const REQ_FIRST = new Set(['body', 'query', 'params', 'headers', 'cookies', 'nextUrl', 'url', 'originalUrl', 'hostname', 'host', 'protocol', 'get', 'header', 'json', 'formData', 'text']);
const PASS_METHODS = new Set(['toString', 'trim', 'toLowerCase', 'toUpperCase', 'slice', 'substring', 'replace', 'concat', 'toFixed', 'valueOf', 'at', 'padStart', 'padEnd']);
const CONVERT_FNS = new Set(['Number', 'parseInt', 'parseFloat', 'String', 'BigInt', 'Boolean']);
const MATH_PASS = new Set(['round', 'floor', 'ceil', 'trunc', 'abs']);
const ITER_METHODS = new Set(['map', 'forEach', 'flatMap', 'filter', 'some', 'every', 'reduce', 'find']);

export interface Taint {
  names: Set<string>;
  /** Identifiers / dotted member paths that appear in an `if` / ternary test (a visible comparison or allowlist). */
  guarded: Set<string>;
}

interface Chain {
  root: Node;
  segs: string[];
  rootCalled: boolean;
}

function chainOf(n: Node): Chain {
  let cur = unwrap(n);
  const segs: string[] = [];
  let rootCalled = false;
  for (let guard = 0; guard < 50 && cur; guard++) {
    if (cur.type === 'MemberExpression' || cur.type === 'OptionalMemberExpression') {
      segs.unshift(propName(cur) ?? '*');
      cur = unwrap(cur.object);
    } else if (cur.type === 'CallExpression' || cur.type === 'OptionalCallExpression') {
      const callee = unwrap(cur.callee);
      if (callee.type === 'Identifier') rootCalled = true;
      cur = callee;
    } else break;
  }
  return { root: cur, segs, rootCalled };
}

function isSourceChain(c: Chain): boolean {
  if (!c.root) return false;
  if (c.segs.includes('searchParams')) return true;
  if (c.root.type !== 'Identifier') return false;
  const r = c.root.name;
  if (REQ_ROOTS.has(r)) return c.segs.length > 0 && REQ_FIRST.has(c.segs[0] ?? '');
  if (r === 'searchParams' || r === 'formData') return c.segs.length > 0;
  if ((r === 'headers' || r === 'cookies') && c.rootCalled) return true;
  if (r === 'c' && c.segs[0] === 'req') return true;
  return false;
}

function isLiteral(n: Node): boolean {
  const u = unwrap(n);
  return !!u && (u.type === 'NumericLiteral' || u.type === 'StringLiteral' || u.type === 'BigIntLiteral' || (u.type === 'TemplateLiteral' && u.expressions.length === 0));
}

export function bindNames(pattern: Node, out: Set<string>): void {
  if (!pattern) return;
  switch (pattern.type) {
    case 'Identifier':
      out.add(pattern.name);
      break;
    case 'ObjectPattern':
      for (const p of pattern.properties) bindNames(p.type === 'RestElement' ? p.argument : p.value, out);
      break;
    case 'ArrayPattern':
      for (const e of pattern.elements) bindNames(e, out);
      break;
    case 'AssignmentPattern':
      bindNames(pattern.left, out);
      break;
    case 'RestElement':
      bindNames(pattern.argument, out);
      break;
    default:
  }
}

export function isTainted(node: Node, t: Taint): boolean {
  const n = unwrap(node);
  if (!n) return false;
  switch (n.type) {
    case 'Identifier':
      return t.names.has(n.name);
    case 'TemplateLiteral':
      return n.expressions.some((e: Node) => isTainted(e, t));
    case 'MemberExpression':
    case 'OptionalMemberExpression': {
      const c = chainOf(n);
      if (isSourceChain(c)) return true;
      if (c.root?.type === 'Identifier') return t.names.has(c.root.name);
      return !!c.root && (c.root.type === 'NewExpression') && isTainted(c.root, t);
    }
    case 'CallExpression':
    case 'OptionalCallExpression': {
      const callee = unwrap(n.callee);
      if (callee.type === 'Identifier' && CONVERT_FNS.has(callee.name)) return n.arguments.some((a: Node) => isTainted(a, t));
      const path = calleePath(callee);
      if (path && path.length === 2 && path[0] === 'Math' && MATH_PASS.has(path[1] ?? '')) return n.arguments.some((a: Node) => isTainted(a, t));
      const c = chainOf(n);
      if (isSourceChain(c)) return true;
      if ((callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') && PASS_METHODS.has(propName(callee) ?? '')) return isTainted(callee.object, t);
      return false;
    }
    case 'NewExpression': {
      const callee = unwrap(n.callee);
      return callee.type === 'Identifier' && (callee.name === 'URL' || callee.name === 'URLSearchParams') && n.arguments.length > 0 && isTainted(n.arguments[0], t);
    }
    case 'BinaryExpression': {
      if (!/^(?:\+|-|\*|\/|%|\*\*)$/.test(n.operator)) return false;
      const l = isTainted(n.left, t);
      const r = isTainted(n.right, t);
      if (l && r) return true;
      return (l && isLiteral(n.right)) || (r && isLiteral(n.left));
    }
    case 'LogicalExpression':
      return isTainted(n.left, t) || isTainted(n.right, t);
    case 'ConditionalExpression':
      return isTainted(n.consequent, t) || isTainted(n.alternate, t);
    case 'UnaryExpression':
      return (n.operator === '-' || n.operator === '+') && isTainted(n.argument, t);
    case 'AssignmentExpression':
      return isTainted(n.right, t);
    case 'SequenceExpression':
      return isTainted(n.expressions[n.expressions.length - 1], t);
    default:
      return false;
  }
}

/** Taint of the part of a URL that decides the host: `${origin}/x`, `origin + '/x'`, `req.body.successUrl`. */
export function leadingTainted(node: Node, t: Taint): boolean {
  const n = unwrap(node);
  if (!n) return false;
  if (n.type === 'TemplateLiteral') {
    const first = n.quasis[0]?.value?.cooked ?? '';
    return /^(?:https?:\/\/)?$/.test(first) && n.expressions.length > 0 && leadingTainted(n.expressions[0], t);
  }
  if (n.type === 'BinaryExpression' && n.operator === '+') {
    const l = unwrap(n.left);
    if (l.type === 'StringLiteral') return /^https?:\/\/$/.test(l.value) && isTainted(n.right, t);
    return leadingTainted(l, t);
  }
  if (n.type === 'ConditionalExpression') return leadingTainted(n.consequent, t) || leadingTainted(n.alternate, t);
  if (n.type === 'LogicalExpression') return leadingTainted(n.left, t) || leadingTainted(n.right, t);
  return isTainted(n, t);
}

/** True when the expression mentions a name that shows up in an `if` / ternary test (a comparison or allowlist exists). */
export function isGuarded(node: Node, t: Taint): boolean {
  let hit = false;
  walk(node, (n) => {
    if (hit) return false;
    if (n.type === 'Identifier' && t.guarded.has(n.name)) hit = true;
    else if (n.type === 'MemberExpression') {
      const p = calleePath(n);
      if (p && t.guarded.has(p.join('.'))) hit = true;
    }
    return undefined;
  });
  return hit;
}

function collectGuards(test: Node, out: Set<string>): void {
  let hasCheck = false;
  walk(test, (n) => {
    if (n.type === 'BinaryExpression' && /^(?:<|>|<=|>=|===|!==|==|!=|in)$/.test(n.operator)) hasCheck = true;
    if (n.type === 'CallExpression') {
      const p = propName(unwrap(n.callee));
      if (p && /^(?:includes|has|indexOf|test|startsWith|endsWith|some|every|safeParse|isInteger|isFinite|isNaN)$/.test(p)) hasCheck = true;
    }
    return undefined;
  });
  if (!hasCheck) return;
  walk(test, (n) => {
    if (n.type === 'Identifier') out.add(n.name);
    else if (n.type === 'MemberExpression') {
      const p = calleePath(n);
      if (p) out.add(p.join('.'));
    }
    return undefined;
  });
}

/** Taint set for one handler (or the whole program): iterate declarations to a fixpoint. */
export function buildTaint(root: Node): Taint {
  const t: Taint = { names: new Set(), guarded: new Set() };
  walk(root, (n) => {
    if (isFunction(n)) for (const p of n.params ?? []) if (p.type === 'Identifier' && p.name === 'formData') t.names.add('formData');
    if (n.type === 'IfStatement' || n.type === 'ConditionalExpression') collectGuards(n.test, t.guarded);
    return undefined;
  });
  for (let pass = 0; pass < 6; pass++) {
    const before = t.names.size;
    walk(root, (n) => {
      if (n.type === 'VariableDeclarator' && n.init && isTainted(n.init, t)) bindNames(n.id, t.names);
      else if (n.type === 'AssignmentExpression' && n.operator === '=' && n.left.type === 'Identifier' && isTainted(n.right, t)) t.names.add(n.left.name);
      else if (n.type === 'ForOfStatement' && isTainted(n.right, t)) {
        const d = n.left;
        if (d.type === 'VariableDeclaration') for (const dd of d.declarations) bindNames(dd.id, t.names);
      } else if ((n.type === 'CallExpression' || n.type === 'OptionalCallExpression')) {
        const callee = unwrap(n.callee);
        const m = propName(callee);
        if (m && ITER_METHODS.has(m) && isTainted(callee.object, t)) {
          const cb = n.arguments[0];
          if (cb && isFunction(cb)) for (const p of cb.params) bindNames(p, t.names);
        }
      }
      return undefined;
    });
    if (t.names.size === before) break;
  }
  // `const base = ALLOWED.includes(origin) ? origin : fallback`: the declared name inherits the guard.
  for (let pass = 0; pass < 2; pass++) {
    walk(root, (n) => {
      if (n.type === 'VariableDeclarator' && n.init && isGuarded(n.init, t)) bindNames(n.id, t.guarded);
      return undefined;
    });
  }
  return t;
}

export { keyName };
