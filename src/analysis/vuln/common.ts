/** Shared helpers for the 0.8 recall checks (path traversal, command injection, edge functions, server-action IDOR). */
import type { N, Scope } from '../web/taint';
import { calleeName, chainOf, dataKeys, isFunctionNode, scopeChain, stringValue, touchesKeys, unwrap, walk } from '../web/taint';

/** Is the call `exec`-like through an import: member of a module-ish namespace or a bare imported name? */
export function importedFrom(name: string, imports: Map<string, { module: string; imported: string }>, mods: RegExp): boolean {
  const i = imports.get(name);
  return !!i && mods.test(i.module);
}

const GUARD_CALL_NAME = /^(?:startsWith|includes|indexOf|test|has|relative|isInside|isSubPath|isPathInside|contains|realpath|realpathSync|match|every|some)$/;
const GUARD_NAME_LIKE = /(?:safe|sanitiz|valid|allow|inside|contain|within|secure|escape|quote|whitelist|assert|verify|isPathInside|sanitize|confine|jail|isUnder|underDir|inDir|isIn[A-Z_]|canAccess|hasAccess|canRead|canWrite|canView|isOwner|isAuthori[sz]ed|authori[sz]e)/i;

/** Names of functions in this file whose body checks containment of a path (`startsWith(base)`, `relative()`, `isRelativeTo`...): a same-file helper counts as a guard. */
function containmentHelpers(program: N): Set<string> {
  const names = new Set<string>();
  const check = (name: string | undefined, body: N): void => {
    if (!name || !body) return;
    let hit = false;
    walk(body, (n) => {
      if (hit) return false;
      if (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') {
        const m = calleeName(n) ?? '';
        if (/^(?:startsWith|relative|isRelative|isAbsolute|realpath|realpathSync)$/.test(m) || /(?:isPathInside|isSubPath)/.test(m)) hit = true;
      }
      return undefined;
    });
    if (hit) names.add(name);
  };
  walk(program.program ?? program, (n) => {
    if (n.type === 'FunctionDeclaration' && n.id) check(n.id.name, n.body);
    else if (n.type === 'VariableDeclarator' && n.id?.type === 'Identifier' && n.init && (n.init.type === 'ArrowFunctionExpression' || n.init.type === 'FunctionExpression')) check(n.id.name, n.init.body);
    return undefined;
  });
  return names;
}

/**
 * Is the value that reaches `sinkNode` checked before the sink: an allowlist / equality comparison, startsWith / includes /
 * regex test / relative() on it, or a call to a helper named like a validator that receives it? Any such check counts
 * (precision first): we only report values that reach the sink with no visible check at all.
 */
export function hasValueGuard(sinkNode: N, args: N[], ancestors: N[], program: N): boolean {
  const chain = scopeChain(ancestors, program);
  const keys = dataKeys(args, chain);
  if (keys.size === 0) return false;
  const roots: N[] = [];
  for (let i = ancestors.length - 1; i >= 0; i--) if (isFunctionNode(ancestors[i])) roots.push(ancestors[i]);
  if (roots.length === 0) roots.push(program.program ?? program);
  let found = false;
  const helpers = containmentHelpers(program);
  for (const root of roots) {
    walk(root, (n) => {
      if (found) return false;
      if (n === sinkNode) return false;
      if (n.start != null && sinkNode.start != null && n.start >= sinkNode.start) return undefined;
      if (n.type === 'BinaryExpression' && /^(?:===|==|!==|!=)$/.test(n.operator)) {
        const lt = touchesKeys(n.left, keys);
        const rt = touchesKeys(n.right, keys);
        if (lt !== rt) {
          const other = unwrap(lt ? n.right : n.left);
          const mine = unwrap(lt ? n.left : n.right);
          if (mine.type === 'UnaryExpression') return undefined;
          const s = stringValue(other);
          if (other.type === 'NullLiteral' || (other.type === 'Identifier' && other.name === 'undefined') || s === '' || other.type === 'BooleanLiteral' || other.type === 'NumericLiteral') return undefined;
          if (other.type === 'StringLiteral' || other.type === 'Identifier' || other.type === 'MemberExpression') found = true;
        }
      } else if (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') {
        const callee = unwrap(n.callee);
        const name = calleeName(n) ?? '';
        const isMember = callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression';
        const objTouches = isMember && touchesKeys(callee.object, keys);
        const argTouches = n.arguments.some((a: N) => touchesKeys(a, keys));
        if (isMember && GUARD_CALL_NAME.test(name) && (objTouches || argTouches)) found = true;
        else if ((GUARD_NAME_LIKE.test(name) || helpers.has(name)) && (argTouches || objTouches)) found = true;
      } else if (n.type === 'RegExpLiteral') {
        // a regex literal next to the value is only a guard through .test()/match(), handled above
      }
      return undefined;
    });
    if (found) break;
  }
  return found;
}

export function enclosingScopes(ancestors: N[], program: N): Scope[] {
  return scopeChain(ancestors, program);
}

/** `a.b.c` text of a callee, or null. */
export function calleeText(call: N): string | null {
  const c = chainOf(unwrap(call.callee));
  return c ? c.join('.') : null;
}
