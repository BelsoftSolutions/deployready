/** Small Babel helpers shared by the payments checks: parse once, walk with ancestors, unwrap TS noise. */
import { parse } from '@babel/parser';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type Node = any;

export function parseJs(source: string): Node | null {
  try {
    return parse(source, {
      sourceType: 'unambiguous',
      errorRecovery: true,
      plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'topLevelAwait', 'importAssertions'],
    });
  } catch {
    return null;
  }
}

const SKIP_KEYS = new Set(['loc', 'start', 'end', 'extra', 'leadingComments', 'trailingComments', 'innerComments', 'range', 'errors', 'tokens', 'comments']);

/** Depth-first walk. `visit` returns false to skip the children of a node. */
export function walk(node: Node, visit: (n: Node, ancestors: Node[]) => boolean | void, ancestors: Node[] = []): void {
  if (!node || typeof node.type !== 'string') return;
  if (visit(node, ancestors) === false) return;
  ancestors.push(node);
  for (const key of Object.keys(node)) {
    if (SKIP_KEYS.has(key)) continue;
    const v = node[key];
    if (Array.isArray(v)) {
      for (const c of v) if (c && typeof c.type === 'string') walk(c, visit, ancestors);
    } else if (v && typeof v.type === 'string') {
      walk(v, visit, ancestors);
    }
  }
  ancestors.pop();
}

export function isFunction(n: Node): boolean {
  return !!n && /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression|ObjectMethod|ClassMethod)$/.test(n.type);
}

/** Strip parentheses, `as`, `!`, `await` and type assertions. */
export function unwrap(n: Node): Node {
  let cur = n;
  while (cur) {
    if (
      cur.type === 'TSAsExpression' ||
      cur.type === 'TSNonNullExpression' ||
      cur.type === 'TSTypeAssertion' ||
      cur.type === 'TSSatisfiesExpression' ||
      cur.type === 'ParenthesizedExpression' ||
      cur.type === 'TypeCastExpression'
    ) {
      cur = cur.expression;
    } else if (cur.type === 'AwaitExpression') {
      cur = cur.argument;
    } else break;
  }
  return cur;
}

/** `a.b.c` or `a['b'].c` property name for a member expression property, or null for dynamic keys. */
export function propName(m: Node): string | null {
  if (!m || (m.type !== 'MemberExpression' && m.type !== 'OptionalMemberExpression')) return null;
  const p = m.property;
  if (!m.computed && p.type === 'Identifier') return p.name;
  if (p.type === 'StringLiteral') return p.value;
  return null;
}

export function keyName(k: Node): string | null {
  if (!k) return null;
  if (k.type === 'Identifier') return k.name;
  if (k.type === 'StringLiteral') return k.value;
  return null;
}

/** Callee as a dotted path (`stripe.checkout.sessions.create`), or null when it contains calls / dynamic keys. */
export function calleePath(callee: Node): string[] | null {
  const parts: string[] = [];
  let cur = unwrap(callee);
  while (cur) {
    if (cur.type === 'Identifier') {
      parts.unshift(cur.name);
      return parts;
    }
    if (cur.type === 'ThisExpression') {
      parts.unshift('this');
      return parts;
    }
    if (cur.type === 'MemberExpression' || cur.type === 'OptionalMemberExpression') {
      const n = propName(cur);
      if (n === null) return null;
      parts.unshift(n);
      cur = unwrap(cur.object);
      continue;
    }
    return null;
  }
  return null;
}

export function lineOf(n: Node): number {
  return n?.loc?.start?.line ?? 1;
}

/** Text a node's identifiers and string literals contribute: used to look for "verification" vocabulary in real code only. */
export function codeWords(ast: Node): string {
  const out: string[] = [];
  walk(ast, (n) => {
    if (n.type === 'Identifier' || n.type === 'JSXIdentifier') out.push(n.name);
    else if (n.type === 'StringLiteral') out.push(n.value);
    else if (n.type === 'TemplateElement') out.push(n.value?.cooked ?? '');
  });
  return out.join('\n');
}
