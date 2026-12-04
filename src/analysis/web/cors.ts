/**
 * cors-reflected-origin (CWE-942): Access-Control-Allow-Origin is taken from the request's Origin header (or the cors
 * middleware is told to accept every origin). With credentials this lets any website read the logged-in user's data.
 */
import type { Finding } from '../../types';
import { webFinding } from './common';
import { guardStrength, isFunctionNode, isJsPath, isTainted, lineOf, parseCached, scopeChain, snippet, stringValue, unwrap, walk, walkShallow, type N } from './taint';

const ACAO = /^access-control-allow-origin$/i;
const ACAC = /^access-control-allow-credentials$/i;

function propKey(p: N): string | null {
  if (p.type !== 'ObjectProperty' && p.type !== 'ObjectMethod') return null;
  if (p.key.type === 'Identifier') return p.computed ? null : p.key.name;
  if (p.key.type === 'StringLiteral') return p.key.value;
  return null;
}

function isTrue(n: N): boolean {
  const x = unwrap(n);
  return (x?.type === 'BooleanLiteral' && x.value === true) || (x?.type === 'StringLiteral' && x.value === 'true');
}

/** A cors `origin` callback that accepts everything: `(origin, cb) => cb(null, true)` / `cb(null, origin)` with no check. */
function acceptsEveryOrigin(fn: N): boolean {
  if (!isFunctionNode(fn) || fn.params.length < 2) return false;
  const origin = fn.params[0].type === 'Identifier' ? fn.params[0].name : null;
  const cb = fn.params[1].type === 'Identifier' ? fn.params[1].name : null;
  if (!cb) return false;
  let accepts = false;
  let checks = false;
  walkShallow(fn.body, (n) => {
    if (n.type === 'CallExpression' && n.callee.type === 'Identifier' && n.callee.name === cb) {
      const a = n.arguments;
      if (a.length >= 2 && (isTrue(a[1]) || (origin && a[1].type === 'Identifier' && a[1].name === origin))) accepts = true;
    }
    if (n.type === 'IfStatement' || n.type === 'ConditionalExpression' || n.type === 'SwitchStatement' || n.type === 'TryStatement') checks = true;
    if (n.type === 'BinaryExpression' && /^(?:===|==|!==|!=)$/.test(n.operator)) checks = true;
    if (n.type === 'LogicalExpression') checks = true;
    if (n.type === 'CallExpression' && n.callee.type === 'MemberExpression' && /^(?:includes|has|indexOf|test|some|startsWith|endsWith|match|every)$/.test(n.callee.property?.name ?? '')) checks = true;
  });
  return accepts && !checks;
}

function matchAllRegex(n: N): boolean {
  const x = unwrap(n);
  return x?.type === 'RegExpLiteral' && /^(?:\^?\.[*+]\$?|\^?\(\.\*\)\$?)$/.test(x.pattern);
}

/** The node sits in an OPTIONS handler: `app.options(path, ...)` or `if (req.method === 'OPTIONS')`. */
function inPreflight(ancestors: N[], source: string): boolean {
  return ancestors.some((a) => {
    if (a.type === 'CallExpression') {
      const c = unwrap(a.callee);
      return c.type === 'MemberExpression' && !c.computed && c.property?.name === 'options';
    }
    if (a.type === 'IfStatement') return /['"]OPTIONS['"]/i.test(snippet(source, a.test, 120));
    return false;
  });
}

const DEV_TEST_RE = /\bimport\.meta\.env\.DEV\b|\b__DEV__\b|NODE_ENV\s*===?\s*['"](?:development|dev)['"]|NODE_ENV\s*!==?\s*['"]production['"]|\bisDev(?:elopment)?\b/;

/** The node sits in the branch of an `if (NODE_ENV === 'development')` that only runs in development. */
function inDevBranch(node: N, ancestors: N[], source: string): boolean {
  return ancestors.some((a) => {
    if (a.type !== 'IfStatement' || !a.consequent || a.consequent.start === undefined) return false;
    if (node.start < a.consequent.start || node.end > a.consequent.end) return false;
    return DEV_TEST_RE.test(snippet(source, a.test, 160)) && !/NODE_ENV\s*===?\s*['"]production['"]/.test(snippet(source, a.test, 160));
  });
}

export function corsJs(relPath: string, source: string): Finding[] {
  if (!isJsPath(relPath)) return [];
  if (!/access-control-allow-origin|cors/i.test(source)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];

  interface Hit {
    node: N;
    line: number;
    evidence: string;
    /** Set only inside an OPTIONS (preflight) handler. */
    preflight?: boolean;
    /** Set only inside a development-only branch. */
    devOnly?: boolean;
  }
  const hits: Hit[] = [];
  let allowlistMiddleware = false;
  let credentials = false;

  walk(ast.program, (n, ancestors) => {
    // credentials evidence: header call or `credentials: true` option / header property
    if (n.type === 'ObjectProperty') {
      const k = propKey(n);
      if (k && ACAC.test(k) && isTrue(n.value)) credentials = true;
      if (k === 'credentials' && isTrue(n.value)) credentials = true;
    }
    if (n.type === 'CallExpression') {
      const callee = unwrap(n.callee);
      const method = callee.type === 'MemberExpression' && !callee.computed ? callee.property.name : null;
      const a0 = n.arguments[0] ? stringValue(n.arguments[0]) : null;
      if (method && /^(?:setHeader|header|set|append|setHeaders)$/.test(method) && a0 && ACAC.test(a0) && n.arguments[1] && isTrue(n.arguments[1])) credentials = true;

      // header call: res.setHeader('Access-Control-Allow-Origin', <request value>)
      if (method && /^(?:setHeader|header|set|append)$/.test(method) && a0 && ACAO.test(a0) && n.arguments[1]) {
        const chain = scopeChain(ancestors, ast);
        const v = n.arguments[1];
        if (isTainted(v, chain) && guardStrength(n, [v], ancestors, ast, { mode: 'request' }) !== 'strong') hits.push({ node: n, line: lineOf(n), evidence: snippet(source, n), preflight: inPreflight(ancestors, source), devOnly: inDevBranch(n, ancestors, source) });
      }
      // cors({ origin: true }) / app.enableCors({ origin: ... }) / register(cors, { origin: ... })
      const name = callee.type === 'Identifier' ? callee.name : callee.type === 'MemberExpression' ? callee.property?.name : '';
      if (/cors/i.test(name ?? '') || (name === 'register' && /cors/i.test(snippet(source, n.arguments[0] ?? n, 40)))) {
        for (const arg of n.arguments) {
          const o = unwrap(arg);
          if (o.type !== 'ObjectExpression') continue;
          for (const p of o.properties) {
            if (propKey(p) !== 'origin') continue;
            const v = p.type === 'ObjectMethod' ? p : unwrap(p.value);
            const chain = scopeChain(ancestors, ast);
            if (v.type === 'ArrayExpression' || v.type === 'StringLiteral' || v.type === 'RegExpLiteral' || (isFunctionNode(v) && !acceptsEveryOrigin(v)) || (p.type === 'ObjectMethod' && !acceptsEveryOrigin(p))) {
              if (!(v.type === 'RegExpLiteral' && matchAllRegex(v)) && !(v.type === 'StringLiteral' && v.value === '*')) allowlistMiddleware = true;
            }
            if (isTrue(v) && v.type === 'BooleanLiteral') hits.push({ node: p, line: lineOf(p), evidence: snippet(source, p) });
            else if (matchAllRegex(v)) hits.push({ node: p, line: lineOf(p), evidence: snippet(source, p) });
            else if (v.type !== 'ObjectMethod' && !isFunctionNode(v) && isTainted(v, chain)) hits.push({ node: p, line: lineOf(p), evidence: snippet(source, p) });
            else if (isFunctionNode(v) && acceptsEveryOrigin(v)) hits.push({ node: p, line: lineOf(p), evidence: snippet(source, p) });
            else if (p.type === 'ObjectMethod' && acceptsEveryOrigin(p)) hits.push({ node: p, line: lineOf(p), evidence: snippet(source, p) });
          }
        }
      }
    }
    // headers: { 'Access-Control-Allow-Origin': origin } and res.set({ ... })
    if (n.type === 'ObjectProperty') {
      const k = propKey(n);
      if (k && ACAO.test(k)) {
        const chain = scopeChain(ancestors, ast);
        if (isTainted(n.value, chain) && guardStrength(n, [n.value], ancestors, ast, { mode: 'request' }) !== 'strong') hits.push({ node: n, line: lineOf(n), evidence: snippet(source, n), devOnly: inDevBranch(n, ancestors, source) });
      }
    }
    return undefined;
  });

  // `cors: { origin: true }` as a plain option object (Nest, Socket.IO, Fastify register)
  walk(ast.program, (n) => {
    if (n.type === 'ObjectProperty' && propKey(n) === 'cors' && unwrap(n.value).type === 'ObjectExpression') {
      for (const p of unwrap(n.value).properties) {
        if (propKey(p) === 'origin' && p.type === 'ObjectProperty' && unwrap(p.value).type === 'BooleanLiteral' && unwrap(p.value).value === true) {
          hits.push({ node: p, line: lineOf(p), evidence: snippet(source, p) });
        }
      }
    }
  });

  const out: Finding[] = [];
  const seen = new Set<number>();
  // Reflection only in the preflight handler: the real responses carry the main middleware's headers, so with an allowlist
  // there (or no cookie / session auth at all) a foreign site cannot read them.
  const cookieAuth = /\bcookie|\bsession\b|express-session|passport|credentials\s*:\s*['"]include['"]/i.test(source);
  for (const h of hits) {
    if (seen.has(h.line)) continue;
    seen.add(h.line);
    const preflightOnly = Boolean(h.preflight) && hits.every((x) => x.preflight) && (allowlistMiddleware || !cookieAuth);
    out.push(
      webFinding({
        rule: 'cors-reflected-origin',
        title: credentials ? 'CORS reflects any Origin with credentials allowed' : 'CORS reflects the request Origin',
        severity: preflightOnly || h.devOnly ? 'info' : credentials ? 'critical' : 'warning',
        file: relPath,
        line: h.line,
        description: h.devOnly
          ? 'Access-Control-Allow-Origin is copied from the request Origin, but only in a development-only branch; production takes the other branch. Make sure NODE_ENV is "production" on the deployed server.'
          : preflightOnly
          ? 'The OPTIONS (preflight) handler copies the request Origin into Access-Control-Allow-Origin, but the main CORS middleware restricts origins, so real responses are not readable cross-site. Still, make the preflight use the same allowlist.'
          : credentials
          ? 'Access-Control-Allow-Origin is copied from the request Origin while credentials are allowed. Any website a logged-in user visits can read authenticated responses from this API with their cookies.'
          : 'Access-Control-Allow-Origin is copied from the request Origin, so every website is treated as trusted. Combined with credentials or cookie auth this lets any site read private responses.',
        recommendation: 'Compare the Origin header against an explicit allowlist and only echo it back when it matches. Never combine a reflected or wildcard origin with Access-Control-Allow-Credentials: true.',
        cwe: 'CWE-942',
        owasp: 'A02:2025',
        evidence: h.evidence,
      }),
    );
  }
  return out;
}
