/**
 * hardcoded-secret (CWE-798): a secret-named environment variable with a literal fallback that is then used in an authentication comparison
 * (`const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123'; if (input !== ADMIN_PASSWORD) ...`, `Deno.env.get('ADMIN_TOKEN') ?? 'changeme'`).
 * Whenever the variable is not set in production the literal is the credential, and anyone who reads the repository has it.
 * Warning by default; critical when the other side of the comparison is taken from the request (a real login check in a route / Edge Function).
 * The literal is never printed.
 */
import type { Finding } from '../../types';
import { webFinding } from '../web/common';
import { isJsPath, parseCached, scopeChain, isTainted, unwrap, walk, type N } from '../web/taint';
import { isNonProdPath } from '../../secrets/precision';
import { passwordGate } from './handoutGate';

const SECRET_ENV_RE = /(?:PASS(?:WORD|WD|CODE)?|SECRET|TOKEN|CREDENTIAL|JWT|(?:^|_)(?:API|AUTH|ACCESS|ADMIN|MASTER|BEARER)_?KEY|(?:^|_)PIN(?:$|_))/i;
const PUBLIC_ENV_RE = /PUBLIC|PUBLISHABLE|ANON|VITE_|REACT_APP_/i;
const PLACEHOLDER_RE = /^(?:your|enter|type|input|replace|change[-_ ]?me[-_ ]?(?:please|now|later)|insert|xxx)|^<.*>$|^[.*•x]+$|\s|^https?:\/\//i;

function envNameOf(n: N, source: string): string | null {
  const x = unwrap(n);
  if (!x) return null;
  const text = (m: N): string => source.slice(m.start ?? 0, m.end ?? 0).replace(/\s+/g, '');
  if (x.type === 'MemberExpression' || x.type === 'OptionalMemberExpression') {
    if (!/^(?:process|Bun|import\.meta)\.env$/.test(text(x.object))) return null;
    if (!x.computed && x.property.type === 'Identifier') return x.property.name;
    if (x.computed && x.property.type === 'StringLiteral') return x.property.value;
    return null;
  }
  if (x.type === 'CallExpression' || x.type === 'OptionalCallExpression') {
    const c = unwrap(x.callee);
    if ((c.type === 'MemberExpression' || c.type === 'OptionalMemberExpression') && !c.computed && c.property.type === 'Identifier' && c.property.name === 'get' && text(c.object) === 'Deno.env') {
      const a = x.arguments[0];
      if (a && a.type === 'StringLiteral') return a.value;
    }
  }
  return null;
}

function literalOf(n: N): string | null {
  const x = unwrap(n);
  if (x.type === 'StringLiteral') return x.value;
  if (x.type === 'TemplateLiteral' && x.expressions.length === 0) return x.quasis[0]?.value?.cooked ?? null;
  return null;
}

function nameOfExpr(n: N): string {
  const x = unwrap(n);
  if (x.type === 'Identifier') return x.name;
  if ((x.type === 'MemberExpression' || x.type === 'OptionalMemberExpression') && !x.computed && x.property.type === 'Identifier' && unwrap(x.object).type === 'Identifier') return `${unwrap(x.object).name}.${x.property.name}`;
  return '';
}

export function envDefaultCredential(relPath: string, source: string): Finding[] {
  if (!isJsPath(relPath) || isNonProdPath(relPath)) return [];
  if (!/\benv\b/.test(source) || !/\|\||\?\?/.test(source) || !/[!=]==?/.test(source)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  type Cred = { line: number; names: Set<string>; direct: N | null };
  const creds: Cred[] = [];
  walk(ast.program, (n, ancestors) => {
    if (n.type !== 'LogicalExpression' || (n.operator !== '||' && n.operator !== '??')) return;
    const env = envNameOf(n.left, source);
    const lit = literalOf(n.right);
    if (!env || lit === null || lit.length < 6 || !SECRET_ENV_RE.test(env) || PUBLIC_ENV_RE.test(env) || PLACEHOLDER_RE.test(lit)) return;
    const names = new Set<string>();
    let direct: N | null = null;
    let parent = ancestors[ancestors.length - 1];
    while (parent && (parent.type === 'ParenthesizedExpression' || parent.type === 'TSAsExpression' || parent.type === 'TSNonNullExpression')) parent = ancestors[ancestors.indexOf(parent) - 1];
    if (parent?.type === 'BinaryExpression' && /^[!=]==?$/.test(parent.operator)) direct = parent;
    else if (parent?.type === 'VariableDeclarator' && parent.id.type === 'Identifier') names.add(parent.id.name);
    else if (parent?.type === 'ObjectProperty' && !parent.computed) {
      const key = parent.key.type === 'Identifier' ? parent.key.name : parent.key.type === 'StringLiteral' ? parent.key.value : '';
      const decl = ancestors.slice().reverse().find((a: N) => a.type === 'VariableDeclarator' && a.id.type === 'Identifier');
      if (key && decl) names.add(`${decl.id.name}.${key}`);
    } else if (parent?.type === 'AssignmentExpression') {
      const nm = nameOfExpr(parent.left);
      if (nm) names.add(nm);
    }
    if (direct || names.size > 0) creds.push({ line: n.loc.start.line, names, direct });
  });
  if (creds.length === 0) return [];
  const covered = new Set(passwordGate(relPath, source).map((f) => f.line));
  const out: Finding[] = [];
  const lines = source.split('\n');
  const seen = new Set<number>();
  for (const c of creds) {
    if (covered.has(c.line) || seen.has(c.line)) continue;
    let other: N | null = null;
    let chain: ReturnType<typeof scopeChain> = [];
    if (c.direct) {
      const [a, b] = [unwrap(c.direct.left), unwrap(c.direct.right)];
      other = literalOf(a) === null && envNameOf(a, source) === null && a.type !== 'LogicalExpression' ? a : b;
    }
    walk(ast.program, (n, ancestors) => {
      if (other && c.direct) return false;
      if (n.type !== 'BinaryExpression' || !/^[!=]==?$/.test(n.operator)) return;
      const [a, b] = [unwrap(n.left), unwrap(n.right)];
      for (const [x, y] of [[a, b], [b, a]] as [N, N][]) {
        const nm = nameOfExpr(x);
        if (nm && c.names.has(nm) && literalOf(y) === null && y.type !== 'NumericLiteral' && !(y.type === 'Identifier' && y.name === 'undefined')) {
          if (!other || (!chain.length && isTainted(y, scopeChain(ancestors, ast)))) {
            other = y;
            chain = scopeChain(ancestors, ast);
          }
        }
      }
    });
    if (!other) continue;
    if (c.direct) {
      // find the chain of the direct comparison
      walk(ast.program, (n, ancestors) => {
        if (n === c.direct) {
          chain = scopeChain(ancestors, ast);
          return false;
        }
      });
    }
    seen.add(c.line);
    const request = isTainted(other, chain);
    out.push(
      webFinding({
        rule: 'hardcoded-secret',
        title: request ? 'Default admin credential used in the login check' : 'Secret environment variable falls back to a hardcoded default',
        severity: request ? 'critical' : 'warning',
        file: relPath,
        line: c.line,
        description:
          `A secret-named environment variable has a literal fallback written into ${relPath}, and the value is used in an authentication comparison. ` +
          (request
            ? 'The comparison is made against a value taken from the request, so whenever the variable is not set in production the fallback is the working password: anyone who reads the repository logs in with it. '
            : 'Whenever the variable is not set in production the fallback is the working credential, and anyone who reads the repository has it. ') +
          'The literal is not printed here.',
        recommendation:
          'Remove the fallback and fail at startup (or return 500) when the variable is missing. Set a long random value in the deployment environment and rotate the default that was committed.',
        cwe: 'CWE-798',
        owasp: 'A07:2025',
        evidence: (lines[c.line - 1] ?? '').trim().replace(/(['"`])(?:\\.|(?!\1).)*\1/g, "'«REDACTED»'").slice(0, 120),
      }),
    );
  }
  return out;
}
