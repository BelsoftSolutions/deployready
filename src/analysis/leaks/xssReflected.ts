/**
 * Reflected XSS, static (0.8): request data (req.query / req.params / req.body, c.req.query(), searchParams, ...) written
 * into an HTML response with no escaping: `res.send("<p>" + req.query.q + "</p>")`, `res.write(\`<h1>${name}</h1>\`)`,
 * `new Response("<div>" + q, { headers: { 'Content-Type': 'text/html' } })`, `ctx.body = "<p>" + ctx.query.q`.
 * Not a CSS/className builder (that is data, not a request-fed HTML sink). Python (Flask / Django) via line logic.
 */
import type { Finding } from '../../types';
import { webFinding } from '../web/common';
import { findPyFunctions, pyTaintedNames, mentionsName } from '../web/pyTaint';
import { pyCode } from '../web/common';
import { chainOf, enclosingFunction, isJsPath, isRequestSource, isTainted, lineOf, parseCached, rootIdentifier, scopeChain, snippet, unwrap, walk, type N } from '../web/taint';

const PREFILTER = /\.(?:send|write|end)\s*\(|new\s+(?:Next)?Response\s*\(|\.body\s*=|\.html\s*\(/;
const RES_ROOT = /^(?:res|response|resp|reply|_res|rep|ctx|context|c)$/;
const ESCAPE_CALLEE = /escape|sanitiz|encode|purif|xss|clean|strip|filterXSS|he\.|DOMPurify|validator|htmlspecialchars|markupsafe|bleach|cgi\.escape/i;
const NON_HTML_TYPE = /(?:\.type\(|\.contentType\(|\.set\(|\.setHeader\(|\.header\(|\.writeHead\(|['"]content-type['"]\s*:)\s*[^)]{0,40}?['"`](?:application\/json|json|text\/plain|text|txt|application\/xml|text\/xml|xml|text\/csv|csv|application\/octet|image\/|application\/javascript)/i;
const HTML_TAG = /<\/?[A-Za-z!][^>]{0,200}/;

const DESC =
  'Request data is written into an HTML response without escaping. An attacker sends a victim a link whose parameter contains a <script> tag; it runs in the victim\'s browser on your origin and can read their session, call your API as them, or rewrite the page.';
const REC = 'Escape the value before it enters HTML (escape-html, he.encode, a template engine with auto-escaping such as res.render), or return JSON / text/plain. Never concatenate request data into markup.';

function literalHtml(n: N): boolean {
  const x = unwrap(n);
  if (!x) return false;
  if (x.type === 'StringLiteral') return HTML_TAG.test(x.value);
  if (x.type === 'TemplateLiteral') return x.quasis.some((q: N) => HTML_TAG.test(q.value.cooked ?? '')) || x.expressions.some(literalHtml);
  if (x.type === 'BinaryExpression' && x.operator === '+') return literalHtml(x.left) || literalHtml(x.right);
  return false;
}

/** The expression passes through an escaping call, or replaces `<` / `&` / quotes. */
function hasEscaping(n: N): boolean {
  let found = false;
  walk(n, (m) => {
    if (found) return false;
    if (m.type === 'CallExpression' || m.type === 'OptionalCallExpression') {
      const c = unwrap(m.callee);
      const name = c.type === 'Identifier' ? c.name : chainOf(c)?.join('.') ?? '';
      if (ESCAPE_CALLEE.test(name)) found = true;
      const prop = c.type === 'MemberExpression' && !c.computed ? c.property?.name : '';
      if ((prop === 'replace' || prop === 'replaceAll') && m.arguments[0]) {
        const a = unwrap(m.arguments[0]);
        const src = a.type === 'RegExpLiteral' ? a.pattern : a.type === 'StringLiteral' ? a.value : '';
        if (/[<>&]|\\x3c|\\u003c/i.test(src)) found = true;
      }
    }
    return undefined;
  });
  return found;
}

/** Same-function bindings: `const safe = escapeHtml(q)` already clears taint (unknown calls do not propagate); a replace-escape on a binding is checked here. */
function bindingEscaped(arg: N, chain: ReturnType<typeof scopeChain>): boolean {
  const x = unwrap(arg);
  const names: string[] = [];
  walk(x, (m) => {
    if (m.type === 'Identifier') names.push(m.name);
    return undefined;
  });
  for (const nm of names) {
    for (const scope of chain) {
      const inits = scope.bindings.get(nm);
      if (inits) {
        if (inits.some(hasEscaping)) return true;
        break;
      }
    }
  }
  return false;
}

function build(file: string, line: number, evidence: string, sev: 'critical' | 'warning', bare: boolean): Finding {
  const f = webFinding({
    rule: 'xss-sink',
    title: bare ? 'Reflected XSS: request data echoed in an HTML response' : 'Reflected XSS: request data concatenated into an HTML response',
    severity: sev,
    file,
    line,
    description: DESC,
    recommendation: REC,
    cwe: 'CWE-79',
    owasp: 'A05:2025',
    evidence,
  });
  return sev === 'critical' ? { ...f, proven: true } : f;
}

export function xssReflectedJs(relPath: string, source: string): Finding[] {
  if (!isJsPath(relPath) || !PREFILTER.test(source)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const out: Finding[] = [];
  const seen = new Set<number>();
  walk(ast.program, (n, ancestors) => {
    let arg: N | null = null;
    if (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') {
      const c = unwrap(n.callee);
      if ((c.type === 'MemberExpression' || c.type === 'OptionalMemberExpression') && !c.computed && c.property.type === 'Identifier') {
        const prop = c.property.name;
        const root = rootIdentifier(c.object);
        if ((prop === 'send' || prop === 'write' || prop === 'end' || prop === 'html') && root && RES_ROOT.test(root) && n.arguments.length > 0) arg = n.arguments[0];
      }
    } else if (n.type === 'NewExpression') {
      const c = unwrap(n.callee);
      if (c.type === 'Identifier' && (c.name === 'Response' || c.name === 'NextResponse') && n.arguments.length > 0 && /text\/html/i.test(snippet(source, n, 600))) arg = n.arguments[0];
    } else if (n.type === 'AssignmentExpression' && n.operator === '=') {
      const ch = chainOf(n.left);
      if (ch && ch.length === 2 && /^(?:ctx|context)$/.test(ch[0]!) && ch[1] === 'body') arg = n.right;
    }
    if (!arg) return;
    const fn = enclosingFunction(ancestors);
    const fnText = fn ? source.slice(fn.start, fn.end) : source;
    if (NON_HTML_TYPE.test(fnText) && !/text\/html/i.test(fnText)) return;
    const chain = scopeChain(ancestors, ast);
    if (!isTainted(arg, chain)) return;
    if (hasEscaping(arg) || bindingEscaped(arg, chain)) return;
    const a = unwrap(arg);
    const html = literalHtml(a);
    // A bare echo (`res.send(req.query.q)`) is a string response Express serves as text/html; objects (req.body) become JSON.
    const bare = !html;
    if (bare && !(isRequestSource(a) && /\.(?:query|params)\b|(?:^|\W)(?:query|params)\(/.test(snippet(source, a, 200)))) return;
    const line = lineOf(n);
    if (seen.has(line)) return;
    seen.add(line);
    out.push(build(relPath, line, snippet(source, n), bare ? 'warning' : 'critical', bare));
  });
  return out;
}

const PY_SINK = /\breturn\s+(?:(?:HttpResponse|HTMLResponse|Response)\s*\(\s*)?(f?["'].*)/;
const PY_ESCAPE = /\b(?:escape|html\.escape|markupsafe|bleach|quote|urlquote|conditional_escape|sanitize|Markup\(|json\.dumps|jsonify)\b/i;

/** Flask / Django / FastAPI: a returned HTML string built from request data. */
export function xssReflectedPython(relPath: string, source: string, lines: string[]): Finding[] {
  if (!/\.py$/i.test(relPath) || !/request\.|Request|@app\.|@router\./.test(source)) return [];
  const out: Finding[] = [];
  for (const fn of findPyFunctions(lines)) {
    const names = pyTaintedNames(fn, lines);
    if (names.size === 0) continue;
    for (let i = fn.defLine + 1; i <= fn.endLine; i++) {
      const code = pyCode(lines[i]!);
      const m = PY_SINK.exec(code);
      if (!m) continue;
      const expr = m[1]!;
      if (!HTML_TAG.test(expr) || PY_ESCAPE.test(code)) continue;
      const fstr = /^f["']/.test(expr) ? [...expr.matchAll(/\{([^{}]+)\}/g)].map((x) => x[1]!) : [];
      const concat = !/^f["']/.test(expr) && /["']\s*(?:\+|%)\s*|\.format\s*\(/.test(expr) ? [expr] : [];
      if (![...fstr, ...concat].some((e) => mentionsName(e, names) || /request\.(?:args|form|values|GET|POST)/.test(e))) continue;
      out.push(build(relPath, i + 1, code.trim().slice(0, 160), 'critical', false));
    }
  }
  return out;
}
