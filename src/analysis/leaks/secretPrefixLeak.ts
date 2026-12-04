/**
 * secret-prefix-leak (0.8, CWE-200): an HTTP handler returns the first characters of a secret
 * (`secret.substring(0, 8)`, `key.slice(0, 6)`) in its response. Even a prefix identifies the credential, narrows a
 * brute force, and confirms to an attacker which provider and key family is in use.
 */
import type { Finding } from '../../types';
import { webFinding } from '../web/common';
import { ADMIN_GATE_RE } from '../vuln/handoutGate';
import { detectGuards } from '../vuln/edgeAuth';
import { chainOf, enclosingFunction, isJsPath, lineOf, parseCached, scopeChain, snippet, unwrap, walk, type N, type Scope } from '../web/taint';

const PREFILTER = /\.(?:substring|substr|slice)\s*\(\s*0\s*,\s*\d/;
const SECRET_NAME = /secret|token|passw|api[_-]?key|apikey|private[_-]?key|service[_-]?role|credential|signing|auth[_-]?key|access[_-]?key|webhook[_-]?secret/i;
const NOT_SECRET = /public|publishable|anon|csrf|max|count|limit|expires|type|length|^tokens?$/i;
const RESPONSE_CALLEE = new Set(['json', 'send', 'end', 'write', 'Response', 'NextResponse', 'jsonResponse', 'respond', 'render']);

function isEnvRead(n: N): string | null {
  const x = unwrap(n);
  if (!x) return null;
  if (x.type === 'MemberExpression' || x.type === 'OptionalMemberExpression') {
    const c = chainOf(x);
    if (c && c.length >= 3 && ((c[0] === 'process' && c[1] === 'env') || (c[0] === 'Deno' && c[1] === 'env') || (c[0] === 'import' && c[1] === 'meta'))) return c[c.length - 1]!;
    if (c && c.length === 2 && c[0] === 'env') return c[1]!;
    return null;
  }
  if (x.type === 'CallExpression') {
    const c = chainOf(x.callee);
    if (c && /^(?:Deno\.env\.get|Bun\.env|config\.get|env\.get|getenv|os\.getenv)$/.test(c.join('.')) && x.arguments[0]?.type === 'StringLiteral') return x.arguments[0].value;
  }
  if (x.type === 'LogicalExpression') return isEnvRead(x.left) ?? isEnvRead(x.right);
  return null;
}

/** Name and origin of what the `.substring()` is called on. */
function secretSource(obj: N, chain: Scope[], depth = 0): { name: string; env: boolean } | null {
  const x = unwrap(obj);
  if (!x || depth > 4) return null;
  const env = isEnvRead(x);
  if (env) return SECRET_NAME.test(env) && !NOT_SECRET.test(env) ? { name: env, env: true } : null;
  if (x.type === 'Identifier') {
    for (const scope of chain) {
      const inits = scope.bindings.get(x.name);
      if (inits) {
        for (const i of inits) {
          const e = isEnvRead(i);
          if (e && SECRET_NAME.test(`${e} ${x.name}`) && !NOT_SECRET.test(e)) return { name: e, env: true };
          const inner = unwrap(i);
          if (inner?.type === 'Identifier' && inner.name !== x.name) {
            const r = secretSource(inner, chain, depth + 1);
            if (r) return r;
          }
        }
        break;
      }
    }
    return SECRET_NAME.test(x.name) && !NOT_SECRET.test(x.name) ? { name: x.name, env: false } : null;
  }
  if (x.type === 'MemberExpression' && !x.computed && x.property.type === 'Identifier') {
    const nm = x.property.name;
    return SECRET_NAME.test(nm) && !NOT_SECRET.test(nm) && chainOf(x)?.[0] !== 'req' ? { name: nm, env: false } : null;
  }
  return null;
}

function inResponse(ancestors: N[]): boolean {
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const a = ancestors[i];
    if (a.type === 'CallExpression' || a.type === 'OptionalCallExpression' || a.type === 'NewExpression') {
      const c = unwrap(a.callee);
      const name = c.type === 'Identifier' ? c.name : c.type === 'MemberExpression' && !c.computed ? c.property?.name : null;
      if (name && RESPONSE_CALLEE.has(name)) return true;
      const root = chainOf(c)?.[0];
      if (root === 'NextResponse' || root === 'Response') return true;
    }
    if (a.type === 'ReturnStatement' || a.type === 'ArrowFunctionExpression') {
      const fn = enclosingFunction(ancestors.slice(0, i + 1));
      const name = fn?.id?.name ?? fn?.key?.name;
      if (a.type === 'ReturnStatement' && name && /^(?:GET|POST|PUT|PATCH|DELETE|handler|loader|action)$/.test(name)) return true;
    }
  }
  return false;
}

export function secretPrefixLeakJs(relPath: string, source: string): Finding[] {
  if (!isJsPath(relPath) || !PREFILTER.test(source)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const out: Finding[] = [];
  const seen = new Set<number>();
  // A key preview behind a caller check and an admin / role gate (admin settings page showing `sk-a...`): the caller is the owner of the key, so only a review item.
  const adminGated = ADMIN_GATE_RE.test(source) && detectGuards(source).user;
  walk(ast.program, (n, ancestors) => {
    if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return;
    const c = unwrap(n.callee);
    if ((c.type !== 'MemberExpression' && c.type !== 'OptionalMemberExpression') || c.computed || c.property.type !== 'Identifier') return;
    if (!/^(?:substring|substr|slice)$/.test(c.property.name)) return;
    const [a0, a1] = n.arguments;
    if (!a0 || a0.type !== 'NumericLiteral' || a0.value !== 0 || !a1 || a1.type !== 'NumericLiteral' || a1.value < 1 || a1.value > 40) return;
    const chain = scopeChain(ancestors, ast);
    const src = secretSource(c.object, chain);
    if (!src || !inResponse(ancestors)) return;
    const line = lineOf(n);
    if (seen.has(line)) return;
    seen.add(line);
    out.push(
      webFinding({
        rule: 'secret-prefix-leak',
        title: src.env ? 'Secret prefix returned in an HTTP response' : 'Secret-named value prefix returned in an HTTP response',
        severity: adminGated ? 'info' : src.env ? 'critical' : 'warning',
        file: relPath,
        line,
        description: `The response includes the first ${a1.value} characters of ${src.env ? `the environment secret ${src.name}` : `a secret-named value (${src.name})`}. A prefix identifies the credential and its provider, shrinks a brute force, and is often enough to match it against a leaked list. Anyone who can call this endpoint reads it.`,
        recommendation: 'Never return any part of a secret. To show that it is configured, return a boolean (`configured: Boolean(process.env.X)`). If the prefix was exposed in production, rotate the secret.',
        cwe: 'CWE-200',
        owasp: 'A02:2025',
        evidence: snippet(source, n),
      }),
    );
  });
  return out;
}
