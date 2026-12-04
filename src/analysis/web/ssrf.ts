/**
 * ssrf (CWE-918): a user-controlled URL (the whole value or its origin) reaches a server-side HTTP client.
 * Safe: constant origin with only path/query interpolated, or a host allowlist check before the call.
 */
import type { Finding } from '../../types';
import { webFinding, pyCode } from './common';
import { collectImports, calleeName, chainOf, guardStrength, isJsPath, lineOf, parseCached, scopeChain, snippet, unwrap, urlTaint, walk, type N, type Scope } from './taint';
import { findPyFunctions, pyGuard, pyTaintedNames, pyUrlTaint, pyResolvedUrlTaint } from './pyTaint';

const HTTP_MODULES = new Set(['axios', 'got', 'needle', 'request', 'undici', 'node-fetch', 'cross-fetch', 'isomorphic-fetch', 'superagent', 'ky', 'ofetch', 'http', 'https', 'node:http', 'node:https', 'phin', 'bent', 'urllib', 'follow-redirects', 'node:undici']);
const CLIENT_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'del', 'head', 'options', 'request', 'fetch', 'stream', 'send']);
const URL_KEYS = new Set(['url', 'uri', 'href', 'baseURL', 'baseUrl']);
const HOST_KEYS = new Set(['host', 'hostname']);

const DESCRIPTION =
  'The server fetches a URL that the caller controls. An attacker can point it at internal services, localhost or the cloud metadata endpoint (169.254.169.254) and read the response or reach systems that are not exposed to the internet.';
const RECOMMENDATION =
  'Do not pass user input as the URL. Build the URL from a constant origin and only interpolate an encoded path segment, or parse the value with new URL() and require its hostname to be in an allowlist (and block private and link-local IP ranges) before fetching.';

function urlArgs(call: N, imports: ReturnType<typeof collectImports>): N[] | null {
  const callee = unwrap(call.callee);
  const args: N[] = call.arguments;
  if (args.length === 0) return null;
  let urlIndex = 0;
  if (callee.type === 'Identifier') {
    const info = imports.get(callee.name);
    if (info) {
      if (!HTTP_MODULES.has(info.module)) return callee.name === 'fetch' ? [args[0]] : null;
      if (info.module === 'needle' && info.imported === 'default') urlIndex = args.length > 1 && typeof unwrap(args[0]).value === 'string' ? 1 : 0;
      else if (info.imported !== 'default' && !CLIENT_METHODS.has(info.imported)) return null;
      else if (/^(?:https?|node:https?)$/.test(info.module) && info.imported === 'default') return null;
    } else if (!/^(?:fetch|\$fetch|ofetch)$/.test(callee.name)) return null;
  } else if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
    const method = calleeName(call);
    const base = chainOf(callee.object);
    if (!method || !base) return null;
    const root = base[0]!;
    const info = imports.get(root);
    const viaImport = !!info && HTTP_MODULES.has(info.module);
    const viaName = !info && /^(?:axios|got|needle|undici|superagent|ky|http|https)$/.test(root);
    const viaGlobal = (root === 'window' || root === 'globalThis' || root === 'self') && method === 'fetch';
    // Headless browsers: `page.goto(url)` fetches the URL from the server (puppeteer / playwright).
    const viaBrowser = base.length === 1 && /^(?:page|tab|webpage|newPage)$/i.test(root) && method === 'goto';
    if (viaBrowser) return [args[0]];
    if (!viaImport && !viaName && !viaGlobal) return null;
    if (!CLIENT_METHODS.has(method)) return null;
    if (info?.module === 'needle' || root === 'needle') urlIndex = method === 'request' ? 1 : 0;
  } else return null;
  const a = args[urlIndex];
  return a ? [a] : null;
}

/** Expressions whose value decides the request target: the URL argument, or `url`/`host` properties of an options object. */
function targetExprs(arg: N): Array<{ expr: N; host: boolean }> {
  const x = unwrap(arg);
  if (x.type !== 'ObjectExpression') return [{ expr: x, host: false }];
  const out: Array<{ expr: N; host: boolean }> = [];
  for (const p of x.properties) {
    if (p.type !== 'ObjectProperty') continue;
    const key = p.key.type === 'Identifier' ? p.key.name : p.key.value;
    if (URL_KEYS.has(key)) out.push({ expr: p.value, host: false });
    else if (HOST_KEYS.has(key)) out.push({ expr: p.value, host: true });
  }
  return out;
}

/** Cheap file-level prefilter: does the source mention an HTTP client at all? */
export const SSRF_PREFILTER = /\b(?:fetch|goto|axios|got|needle|request|undici|superagent|ky|https?|ofetch|\$fetch)\b/;

/**
 * Is `n` an HTTP client call whose URL (origin) is user-controlled under `chain` and not behind a strong guard?
 * Reusable sink matcher: the cross-file flow check calls it with a scope chain where one parameter is tainted.
 */
export function ssrfSinkAt(n: N, ancestors: N[], ast: N, chain: Scope[], imports: ReturnType<typeof collectImports>): boolean {
  if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return false;
  const args = urlArgs(n, imports);
  if (!args) return false;
  for (const { expr, host } of targetExprs(args[0])) {
    const t = urlTaint(expr, chain);
    const controlled = host ? t !== 'none' : t === 'origin';
    if (!controlled) continue;
    const guard = guardStrength(n, [expr], ancestors, ast, { mode: 'request' });
    if (guard === 'strong') continue;
    return true;
  }
  return false;
}

export function ssrfFinding(file: string, line: number, evidence: string): Finding {
  return webFinding({
    rule: 'ssrf',
    title: 'Server-side request forgery: user-controlled URL is fetched',
    severity: 'critical',
    file,
    line,
    description: DESCRIPTION,
    recommendation: RECOMMENDATION,
    cwe: 'CWE-918',
    owasp: 'A01:2025',
    evidence,
  });
}

export function ssrfJs(relPath: string, source: string): Finding[] {
  if (!isJsPath(relPath)) return [];
  if (!SSRF_PREFILTER.test(source)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const imports = collectImports(ast);
  const out: Finding[] = [];
  const seen = new Set<number>();
  walk(ast.program, (n, ancestors) => {
    if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return;
    if (!ssrfSinkAt(n, ancestors, ast, scopeChain(ancestors, ast), imports)) return;
    const line = lineOf(n);
    if (seen.has(line)) return;
    seen.add(line);
    out.push(ssrfFinding(relPath, line, snippet(source, n)));
  });
  return out;
}

// ---------------------------------------------------------------------------------------------------------
// Python
// ---------------------------------------------------------------------------------------------------------

const PY_SINK = /\b(?:requests|httpx)\.(?:get|post|put|patch|delete|head|options|request|stream)\s*\(|(?<![\w.])(?:urllib\.request\.)?urlopen\s*\(|ClientSession\s*\([^)]*\)\.(?:get|post|put|patch|delete|head|request)\s*\(|\b(?:session|client|http_client|async_client|ac|s)\.(?:get|post|put|patch|delete|head|request)\s*\(/;

export function splitArgs(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let cur = '';
  let q: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (q) {
      cur += ch;
      if (ch === '\\') cur += text[++i] ?? '';
      else if (ch === q) q = null;
      continue;
    }
    if (ch === '"' || ch === "'") q = ch;
    else if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) {
      if (depth === 0) break;
      depth--;
    } else if (ch === ',' && depth === 0) {
      parts.push(cur);
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur);
  return parts.map((p) => p.trim());
}

/** Text of the call's arguments after the opening paren at `from`, joined across up to 8 lines. */
export function pyCallArgs(lines: string[], lineIdx: number, from: number): string[] {
  let text = pyCode(lines[lineIdx]!).slice(from);
  let depth = 0;
  const balanced = (t: string): boolean => {
    depth = 1;
    for (const ch of t) {
      if ('([{'.includes(ch)) depth++;
      else if (')]}'.includes(ch)) depth--;
      if (depth === 0) return true;
    }
    return false;
  };
  for (let k = 1; k < 8 && !balanced(text) && lineIdx + k < lines.length; k++) text += ` ${pyCode(lines[lineIdx + k]!).trim()}`;
  return splitArgs(text);
}

export function ssrfPython(relPath: string, source: string, lines: string[]): Finding[] {
  if (!/\.py$/i.test(relPath)) return [];
  if (!/\b(?:requests|httpx|urllib|aiohttp)\b/.test(source)) return [];
  const out: Finding[] = [];
  const seen = new Set<number>();
  for (const fn of findPyFunctions(lines)) {
    const names = pyTaintedNames(fn, lines);
    for (let i = fn.defLine + 1; i <= fn.endLine; i++) {
      const code = pyCode(lines[i]!);
      const m = PY_SINK.exec(code);
      if (!m) continue;
      if (/^(?:session|client|http_client|async_client|ac|s)\./.test(m[0]) && !/\b(?:aiohttp|httpx|requests)\b/.test(source)) continue;
      const args = pyCallArgs(lines, i, m.index + m[0].length);
      if (args.length === 0) continue;
      const isRequestFn = /\.request\s*\($/.test(m[0]);
      let urlArg: string = args.find((a) => /^url\s*=/.test(a))?.replace(/^url\s*=\s*/, '') ?? '';
      if (!urlArg) urlArg = (isRequestFn && args.length > 1 && /^["'][A-Za-z]+["']$/.test(args[0]!) ? args[1] : args[0]) ?? '';
      if (/^\w+\s*=/.test(urlArg) && !/^url\s*=/.test(urlArg)) continue; // keyword argument that is not the URL
      const t = pyResolvedUrlTaint(fn, lines, i, urlArg, names);
      if (t !== 'origin') continue;
      if (pyGuard(lines, fn, i, urlArg, names, 'request') === 'strong') continue;
      if (seen.has(i)) continue;
      seen.add(i);
      out.push(
        webFinding({
          rule: 'ssrf',
          title: 'Server-side request forgery: user-controlled URL is fetched',
          severity: 'critical',
          file: relPath,
          line: i + 1,
          description: DESCRIPTION,
          recommendation: RECOMMENDATION,
          cwe: 'CWE-918',
          owasp: 'A01:2025',
          evidence: code.trim(),
        }),
      );
    }
  }
  return out;
}
