/**
 * open-redirect (CWE-601): a user-controlled value decides where the app redirects.
 * Safe: value must start with a single `/` (and not `//` or `/\`), allowlist comparison, or an `is_safe_url` style helper.
 * A check that exists but can be bypassed (a bare `startsWith('/')`, `startsWith('http://trusted')`) is a warning.
 */
import type { Finding, Severity } from '../../types';
import { webFinding, pyCode } from './common';
import { calleeName, chainOf, collectImports, guardStrength, isHostHeaderRead, isJsPath, lineOf, parseCached, rootIdentifier, scopeChain, snippet, unwrap, urlTaint, walk, type N, type Scope } from './taint';
import { findPyFunctions, pyGuard, pyTaintedNames, pyUrlTaint } from './pyTaint';
export { projectPyRedirectSanitizers } from './pyTaint';
import { pyCallArgs } from './ssrf';

const RES_NAMES = /^(?:res|response|reply|resp|_res|ctx|c|context|r)$/;

const DESCRIPTION =
  'The app redirects to an address taken from the request. An attacker can send a victim a link on your domain that bounces them to a phishing page or a malicious site, which makes the link look trustworthy.';
const RECOMMENDATION =
  'Only redirect to relative paths: require the value to start with a single "/" and not "//" or "/\\", or compare the parsed hostname against an allowlist. Better, map a short key (e.g. ?next=dashboard) to a fixed internal URL.';

interface RedirectTarget {
  expr: N;
}

function stripUrlCtor(expr: N): N {
  const x = unwrap(expr);
  if (x.type === 'NewExpression' && unwrap(x.callee).name === 'URL' && x.arguments.length > 0) return stripUrlCtor(x.arguments[0]);
  return x;
}

function redirectTarget(call: N, imports: ReturnType<typeof collectImports>, scopeNames: (name: string) => boolean): RedirectTarget | null {
  const callee = unwrap(call.callee);
  const args: N[] = call.arguments;
  if (args.length === 0) return null;
  const firstNonNumber = (): N | null => args.find((a) => unwrap(a).type !== 'NumericLiteral') ?? null;
  if (callee.type === 'Identifier') {
    if (!/^(?:redirect|permanentRedirect)$/.test(callee.name)) return null;
    const info = imports.get(callee.name);
    if (info ? info.module.startsWith('.') : scopeNames(callee.name)) return null;
    const a = firstNonNumber();
    return a ? { expr: a } : null;
  }
  if (callee.type !== 'MemberExpression' && callee.type !== 'OptionalMemberExpression') return null;
  const method = calleeName(call);
  if (!method) return null;
  const objChain = chainOf(callee.object);
  const root = objChain?.[0] ?? rootIdentifier(callee.object) ?? '';
  const last = objChain?.[objChain.length - 1] ?? '';
  const isResponseObj = RES_NAMES.test(root) || /^(?:NextResponse|Response)$/.test(last) || (root === 'ctx' && last === 'response');
  if (method === 'redirect' || method === 'location') {
    if (!isResponseObj) return null;
    const a = firstNonNumber();
    return a ? { expr: a } : null;
  }
  if ((method === 'setHeader' || method === 'header' || method === 'set' || method === 'append') && isResponseObj) {
    const name = unwrap(args[0]);
    if (name.type === 'StringLiteral' && name.value.toLowerCase() === 'location' && args[1]) return { expr: args[1] };
    return null;
  }
  if (method === 'writeHead' && isResponseObj) {
    for (const a of args) {
      const o = unwrap(a);
      if (o.type !== 'ObjectExpression') continue;
      for (const p of o.properties) {
        if (p.type !== 'ObjectProperty') continue;
        const k = p.key.type === 'Identifier' ? p.key.name : p.key.value;
        if (typeof k === 'string' && k.toLowerCase() === 'location') return { expr: p.value };
      }
    }
  }
  return null;
}

export const REDIRECT_PREFILTER = /redirect|[Ll]ocation|writeHead/;

/** Names declared in the file (a local function called `redirect` is not the framework one). */
export function declaredNames(ast: N): Set<string> {
  const declared = new Set<string>();
  walk(ast.program, (n) => {
    if (n.type === 'FunctionDeclaration' && n.id) declared.add(n.id.name);
    else if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier') declared.add(n.id.name);
  });
  return declared;
}

/**
 * A base URL the app itself decides: a string literal, an environment variable, this request's own origin / Host header, or
 * an `a || b` / `cond ? a : b` / template of those (`process.env.APP_URL || `https://${req.headers.get('host')}``).
 */
function isOwnBase(expr: N, chain: Scope[], depth = 0): boolean {
  const x = unwrap(expr);
  if (!x || depth > 5) return false;
  switch (x.type) {
    case 'StringLiteral':
      return true;
    case 'LogicalExpression':
      return isOwnBase(x.left, chain, depth + 1) && isOwnBase(x.right, chain, depth + 1);
    case 'ConditionalExpression':
      return isOwnBase(x.consequent, chain, depth + 1) && isOwnBase(x.alternate, chain, depth + 1);
    case 'TemplateLiteral':
      return x.expressions.length > 0 && x.expressions.every((e: N) => isOwnBase(e, chain, depth + 1) || isHostHeaderRead(e, chain));
    case 'MemberExpression':
    case 'OptionalMemberExpression': {
      if (isOwnSiteHeaderRead(x, chain) || isHostHeaderRead(x, chain)) return true;
      const c = chainOf(x);
      if (!c) return false;
      if ((c[0] === 'process' && c[1] === 'env') || (c[0] === 'import' && c[1] === 'meta')) return true;
      const last = c[c.length - 1];
      // req.nextUrl.origin: this site's own origin
      if (c.includes('nextUrl') && last === 'origin') return true;
      // new URL(req.url).origin
      const obj = unwrap(x.object);
      return obj.type === 'NewExpression' && unwrap(obj.callee).name === 'URL' && /^(?:origin|host|hostname|protocol)$/.test(last ?? '') && obj.arguments.length === 1 && isRequestUrlArg(unwrap(obj.arguments[0]));
    }
    case 'Identifier':
      for (const scope of chain) {
        const inits = scope.bindings.get(x.name);
        if (inits) return inits.length > 0 && inits.every((i) => isOwnBase(i, chain, depth + 1));
        if (scope.params.has(x.name)) return false;
      }
      return false;
    case 'BinaryExpression':
      return x.operator === '+' && (isOwnBase(x.left, chain, depth + 1) || isOwnSiteHeaderRead(x.left, chain)) && (isOwnBase(x.right, chain, depth + 1) || isOwnSiteHeaderRead(x.right, chain));
    default:
      return isHostHeaderRead(x, chain) || isOwnSiteHeaderRead(x, chain);
  }
}

/** `req.headers.origin` / `req.headers['x-forwarded-proto']` / `req.protocol`: values describing the request's own site, not a redirect target. */
function isOwnSiteHeaderRead(expr: N, chain: Scope[], depth = 0): boolean {
  const x = unwrap(expr);
  if (!x || depth > 4) return false;
  if (x.type === 'LogicalExpression') return isOwnSiteHeaderRead(x.left, chain, depth + 1) && (unwrap(x.right).type === 'StringLiteral' || isOwnSiteHeaderRead(x.right, chain, depth + 1));
  if (x.type === 'Identifier') {
    for (const scope of chain) {
      const inits = scope.bindings.get(x.name);
      if (inits) return inits.length > 0 && inits.every((i) => isOwnSiteHeaderRead(i, chain, depth + 1) || isHostHeaderRead(i, chain));
      if (scope.params.has(x.name)) return false;
    }
    return false;
  }
  if (x.type !== 'MemberExpression' && x.type !== 'OptionalMemberExpression') {
    if (x.type === 'CallExpression' || x.type === 'OptionalCallExpression') {
      const c = unwrap(x.callee);
      const a = unwrap(x.arguments[0]);
      return (c.type === 'MemberExpression' || c.type === 'OptionalMemberExpression') && !c.computed && /^(?:get|header)$/.test(c.property.name) && a?.type === 'StringLiteral' && /^(?:origin|x-forwarded-proto)$/i.test(a.value);
    }
    return false;
  }
  const c = chainOf(x);
  if (c && /^(?:req|request)$/.test(c[0]!) && c[c.length - 1] === 'protocol') return true;
  const o = unwrap(x.object);
  const isHeaders = (o.type === 'MemberExpression' || o.type === 'OptionalMemberExpression') && !o.computed && o.property.name === 'headers';
  if (!isHeaders) return false;
  const key = x.computed ? (unwrap(x.property).type === 'StringLiteral' ? unwrap(x.property).value : '') : x.property.name;
  return /^(?:origin|x-forwarded-proto)$/i.test(key);
}

/** `req.url` / `request.url` (the request's own URL). */
function isRequestUrlArg(n: N): boolean {
  const c = chainOf(n);
  return !!c && c.length === 2 && /^(?:req|request)$/.test(c[0]!) && c[1] === 'url';
}

/**
 * Is `n` a redirect call whose target is user-controlled under `chain`? Returns 'critical' / 'warning' (weak guard) or
 * null. Reusable sink matcher: the cross-file flow check calls it with a scope chain where one parameter is tainted.
 */
/** `https://${host}${path}` where `host` is the Host / X-Forwarded-Host header: the victim's browser sends your host. */
function originIsOwnHost(value: N, chain: Scope[], depth = 0): boolean {
  let v = unwrap(value);
  if (v.type === 'Identifier' && depth < 3) {
    for (const scope of chain) {
      const inits = scope.bindings.get(v.name);
      if (inits) return inits.length > 0 && inits.every((i) => originIsOwnHost(i, chain, depth + 1));
      if (scope.params.has(v.name)) return false;
    }
    return false;
  }
  v = unwrap(v);
  let lead: { text: string; expr: N | null } | null = null;
  if (v.type === 'TemplateLiteral' && v.expressions.length > 0) lead = { text: v.quasis[0].value.cooked ?? '', expr: v.expressions[0] };
  else if (v.type === 'BinaryExpression' && v.operator === '+') {
    const flat: N[] = [];
    const collect = (n: N): void => {
      const u = unwrap(n);
      if (u.type === 'BinaryExpression' && u.operator === '+') {
        collect(u.left);
        collect(u.right);
      } else flat.push(u);
    };
    collect(v);
    const first = flat[0];
    if (first?.type === 'StringLiteral') lead = { text: first.value, expr: flat[1] ?? null };
    else lead = { text: '', expr: first ?? null };
  }
  if (!lead || !lead.expr) return false;
  if (/^(?:https?:)?\/\/$/i.test(lead.text) && isHostHeaderRead(lead.expr, chain)) return true;
  // `${proto}://${host}/...`: scheme from the request / a literal, then the Host header.
  if (lead.text === '' && v.type === 'TemplateLiteral' && v.expressions.length >= 2 && /^:\/\/$/.test(v.quasis[1].value.cooked ?? '') && (isOwnSiteHeaderRead(lead.expr, chain) || isOwnBase(lead.expr, chain)) && (isHostHeaderRead(v.expressions[1], chain) || isOwnSiteHeaderRead(v.expressions[1], chain))) return true;
  // `${baseUrl}/path?next=${user}`: the origin is the app's own base URL, user input only follows it.
  return lead.text === '' && isOwnBase(lead.expr, chain);
}

export function redirectSinkAt(n: N, ancestors: N[], ast: N, chain: Scope[], imports: ReturnType<typeof collectImports>, declared: Set<string>): Severity | null {
  if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return null;
  const target = redirectTarget(n, imports, (name) => declared.has(name));
  if (!target) return null;
  const value = stripUrlCtor(target.expr);
  if (urlTaint(value, chain) !== 'origin') return null;
  if (originIsOwnHost(value, chain)) return null;
  const guard = guardStrength(n, [value], ancestors, ast, { mode: 'redirect' });
  if (guard === 'strong') return null;
  return guard === 'weak' ? 'warning' : 'critical';
}

export function redirectJs(relPath: string, source: string): Finding[] {
  if (!isJsPath(relPath)) return [];
  if (!REDIRECT_PREFILTER.test(source)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const imports = collectImports(ast);
  const declared = declaredNames(ast);
  const out: Finding[] = [];
  const seen = new Set<number>();
  walk(ast.program, (n, ancestors) => {
    const sev = redirectSinkAt(n, ancestors, ast, scopeChain(ancestors, ast), imports, declared);
    if (!sev) return;
    const line = lineOf(n);
    if (seen.has(line)) return;
    seen.add(line);
    out.push(buildRedirect(relPath, line, snippet(source, n), sev, sev === 'warning'));
  });
  return out;
}

export function buildRedirect(file: string, line: number, evidence: string, severity: Severity, weak: boolean): Finding {
  return webFinding({
    rule: 'open-redirect',
    title: weak ? 'Open redirect: redirect target check can be bypassed' : 'Open redirect: user-controlled redirect target',
    severity,
    file,
    line,
    description: weak
      ? `${DESCRIPTION} A check exists, but a prefix test such as startsWith('/') or startsWith('http://trusted.com') can be bypassed with //evil.com or trusted.com.evil.com.`
      : DESCRIPTION,
    recommendation: RECOMMENDATION,
    cwe: 'CWE-601',
    owasp: 'A01:2025',
    evidence,
  });
}

const PY_REDIRECT = /(?<![\w.])(?:redirect|HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectResponse|flask\.redirect)\s*\(/;

export function redirectPython(relPath: string, source: string, lines: string[], sanitizers?: ReadonlySet<string>): Finding[] {
  if (!/\.py$/i.test(relPath)) return [];
  if (!/redirect|Redirect/.test(source)) return [];
  const out: Finding[] = [];
  const seen = new Set<number>();
  for (const fn of findPyFunctions(lines)) {
    const names = pyTaintedNames(fn, lines, sanitizers);
    for (let i = fn.defLine + 1; i <= fn.endLine; i++) {
      const code = pyCode(lines[i]!);
      const m = PY_REDIRECT.exec(code);
      if (!m) continue;
      const args = pyCallArgs(lines, i, m.index + m[0].length);
      if (args.length === 0) continue;
      const urlArg = (args.find((a) => /^(?:url|to|location)\s*=/.test(a))?.replace(/^\w+\s*=\s*/, '') ?? args[0]!).trim();
      if (pyUrlTaint(urlArg, names) !== 'origin') continue;
      const guard = pyGuard(lines, fn, i, urlArg, names, 'redirect', sanitizers);
      if (guard === 'strong') continue;
      if (seen.has(i)) continue;
      seen.add(i);
      out.push(buildRedirect(relPath, i + 1, code.trim(), guard === 'weak' ? 'warning' : 'critical', guard === 'weak'));
    }
  }
  return out;
}
