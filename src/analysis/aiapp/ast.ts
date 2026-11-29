/** Small AST helpers shared by the AI-app rules (Babel AST, untyped on purpose: nodes are walked structurally). */
import { parse } from '@babel/parser';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type N = any;

export interface ParsedJs {
  ast: N;
  source: string;
}

const cache = new Map<string, { source: string; parsed: ParsedJs | null }>();

/** Parse a JS/TS/JSX file once (cached per path + source). Returns null on failure; never throws. */
export function parseJs(relPath: string, source: string): ParsedJs | null {
  const hit = cache.get(relPath);
  if (hit && hit.source === source) return hit.parsed;
  let parsed: ParsedJs | null = null;
  try {
    const file = parse(source, {
      sourceType: 'unambiguous',
      errorRecovery: true,
      plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'topLevelAwait', 'importAssertions'],
    });
    parsed = { ast: file.program, source };
  } catch {
    parsed = null;
  }
  if (cache.size >= 32) cache.delete(cache.keys().next().value as string);
  cache.set(relPath, { source, parsed });
  return parsed;
}

const SKIP_KEYS = new Set(['loc', 'leadingComments', 'trailingComments', 'innerComments', 'extra', 'type', 'start', 'end', 'range', 'errors', 'tokens']);

export function childNodes(node: N): N[] {
  const out: N[] = [];
  for (const key of Object.keys(node)) {
    if (SKIP_KEYS.has(key)) continue;
    const v = node[key];
    if (Array.isArray(v)) {
      for (const c of v) if (c && typeof c === 'object' && typeof c.type === 'string') out.push(c);
    } else if (v && typeof v === 'object' && typeof v.type === 'string') out.push(v);
  }
  return out;
}

/** Pre-order walk over every node; `visit` returning false skips the subtree. */
export function walk(node: N, visit: (n: N, parent: N | null) => boolean | void, parent: N | null = null): void {
  if (visit(node, parent) === false) return;
  for (const c of childNodes(node)) walk(c, visit, node);
}

export function isFunction(n: N): boolean {
  return !!n && (n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression' || n.type === 'ObjectMethod' || n.type === 'ClassMethod');
}

export function unwrap(n: N): N {
  let cur = n;
  while (cur && (cur.type === 'TSAsExpression' || cur.type === 'TSNonNullExpression' || cur.type === 'ParenthesizedExpression' || cur.type === 'TSSatisfiesExpression' || cur.type === 'TypeCastExpression' || cur.type === 'TSTypeAssertion' || cur.type === 'AwaitExpression')) {
    cur = cur.expression ?? cur.argument;
  }
  return cur;
}

export function isMember(n: N): boolean {
  return !!n && (n.type === 'MemberExpression' || n.type === 'OptionalMemberExpression');
}

export function isCall(n: N): boolean {
  return !!n && (n.type === 'CallExpression' || n.type === 'OptionalCallExpression');
}

/** Property name of a non-computed (or string-literal computed) member, else null. */
export function memberProp(n: N): string | null {
  if (!isMember(n)) return null;
  const p = n.property;
  if (!n.computed && p.type === 'Identifier') return p.name;
  if (p.type === 'StringLiteral') return p.value;
  return null;
}

/** Root identifier name of a member / call chain (`a.b[0].c()` -> `a`), or null. */
export function rootName(n: N): string | null {
  let cur = unwrap(n);
  for (let i = 0; i < 40 && cur; i++) {
    if (cur.type === 'Identifier') return cur.name;
    if (cur.type === 'ThisExpression') return 'this';
    if (isMember(cur)) cur = unwrap(cur.object);
    else if (isCall(cur)) cur = unwrap(cur.callee);
    else if (cur.type === 'NewExpression') return null;
    else return null;
  }
  return null;
}

/** Dotted path of a pure member chain (`a.b.c`), with `[]` for computed segments; null if it is not one. */
export function dottedPath(n: N): string | null {
  const parts: string[] = [];
  let cur = unwrap(n);
  for (let i = 0; i < 40 && cur; i++) {
    if (cur.type === 'Identifier') {
      parts.push(cur.name);
      return parts.reverse().join('.');
    }
    if (cur.type === 'ThisExpression') {
      parts.push('this');
      return parts.reverse().join('.');
    }
    if (cur.type === 'MetaProperty') {
      parts.push(`${cur.meta.name}.${cur.property.name}`);
      return parts.reverse().join('.');
    }
    if (isMember(cur)) {
      const p = memberProp(cur);
      parts.push(p ?? '[]');
      cur = unwrap(cur.object);
      continue;
    }
    return null;
  }
  return null;
}

export function lineOf(n: N): number {
  return n?.loc?.start?.line ?? 1;
}

export function nodeText(src: string, n: N): string {
  return src.slice(n.start, n.end);
}

/** Names bound by a declaration pattern (identifier, object/array destructuring, rest, defaults). */
export function patternNames(p: N, out: string[] = []): string[] {
  if (!p) return out;
  switch (p.type) {
    case 'Identifier':
      out.push(p.name);
      break;
    case 'ObjectPattern':
      for (const prop of p.properties) patternNames(prop.type === 'RestElement' ? prop.argument : prop.value, out);
      break;
    case 'ArrayPattern':
      for (const el of p.elements) patternNames(el, out);
      break;
    case 'AssignmentPattern':
      patternNames(p.left, out);
      break;
    case 'RestElement':
      patternNames(p.argument, out);
      break;
    case 'TSParameterProperty':
      patternNames(p.parameter, out);
      break;
    default:
      break;
  }
  return out;
}

/** String value of a string literal / no-expression template, else null. */
export function stringValue(n: N): string | null {
  const u = unwrap(n);
  if (!u) return null;
  if (u.type === 'StringLiteral') return u.value;
  if (u.type === 'TemplateLiteral' && u.expressions.length === 0) return u.quasis.map((q: N) => q.value.cooked ?? q.value.raw).join('');
  return null;
}

/** Property node of an ObjectExpression by key name. */
export function objProp(obj: N, key: string): N | null {
  if (!obj || obj.type !== 'ObjectExpression') return null;
  for (const p of obj.properties) {
    if (p.type !== 'ObjectProperty' && p.type !== 'ObjectMethod') continue;
    const k = p.key;
    const name = !p.computed && k.type === 'Identifier' ? k.name : k.type === 'StringLiteral' ? k.value : null;
    if (name === key) return p;
  }
  return null;
}

export function propValue(p: N): N | null {
  if (!p) return null;
  return p.type === 'ObjectProperty' ? p.value : p.type === 'ObjectMethod' ? p : null;
}

/** True when the program has a top-level `'use client'` / `'use server'` directive. */
export function hasDirective(program: N, name: string): boolean {
  return (program.directives ?? []).some((d: N) => d.value?.value === name);
}
