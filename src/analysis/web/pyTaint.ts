/**
 * Python taint-lite (0.7): line and indentation logic, comment aware. Finds functions, the names in a function that hold
 * request data (Flask/Django `request.*`, FastAPI route parameters), and classifies how much of a URL the user controls.
 */
import { pyCode } from './common';
import { prefixFixesOrigin } from './taint';
import type { UrlTaint } from './taint';

export interface PyFunction {
  name: string;
  /** 0-based line indexes. */
  defLine: number;
  endLine: number;
  decorators: string[];
  /** Raw parameter text (may span lines). */
  params: string;
  indent: number;
}

const SOURCE_RE = /\b(?:flask\.)?request\.(?:args|form|values|json|GET|POST|data|query_params|path_params|headers|cookies|files|get_json\s*\(|get_data\s*\(|body)\b|\brequest\.GET\b|\brequest\.POST\b|\bawait\s+request\.(?:json|form|body)\s*\(/;
const DI_PARAM = /\b(?:Depends|Request|Response|Session|SessionDep|CurrentUser|BackgroundTasks|Security|WebSocket|HTTPConnection|Header|Cookie|Settings|Annotated\[[^\]]*(?:Depends|Session|CurrentUser))/;
const ROUTE_DECORATOR = /^@\s*[\w.]+\.(?:get|post|put|patch|delete|route|api_route|head|options)\s*\(/;

export function indentOf(line: string): number {
  const m = /^[ \t]*/.exec(line);
  return m ? m[0].replace(/\t/g, '    ').length : 0;
}

export function findPyFunctions(lines: string[]): PyFunction[] {
  const out: PyFunction[] = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)(?:async\s+)?def\s+(\w+)\s*\(/.exec(lines[i]!);
    if (!m) continue;
    const indent = indentOf(lines[i]!);
    // parameters: until the line that closes the signature
    let params = '';
    let j = i;
    let depth = 0;
    let started = false;
    for (; j < lines.length && j < i + 40; j++) {
      const code = pyCode(lines[j]!);
      for (const ch of code) {
        if (ch === '(') {
          depth++;
          started = true;
        } else if (ch === ')') depth--;
      }
      params += ` ${code}`;
      if (started && depth <= 0) break;
    }
    const decorators: string[] = [];
    for (let k = i - 1; k >= 0; k--) {
      const t = lines[k]!.trim();
      if (t.startsWith('@')) decorators.push(t);
      else if (t === '' || t.startsWith('#')) continue;
      else break;
    }
    let end = j;
    for (let k = j + 1; k < lines.length; k++) {
      const l = lines[k]!;
      if (l.trim() === '' || l.trim().startsWith('#')) {
        end = k;
        continue;
      }
      if (indentOf(l) <= indent) break;
      end = k;
    }
    const paramText = params.slice(params.indexOf('(') + 1, params.lastIndexOf(')'));
    out.push({ name: m[2]!, defLine: i, endLine: end, decorators, params: paramText, indent });
  }
  return out;
}

export function isRouteFunction(fn: PyFunction): boolean {
  return fn.decorators.some((d) => ROUTE_DECORATOR.test(d));
}

/** Route parameters that carry user input (everything but injected dependencies). */
function routeParams(fn: PyFunction): string[] {
  const out: string[] = [];
  // split on top-level commas
  let depth = 0;
  let cur = '';
  const parts: string[] = [];
  for (const ch of fn.params) {
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    if (ch === ',' && depth === 0) {
      parts.push(cur);
      cur = '';
    } else cur += ch;
  }
  if (cur.trim()) parts.push(cur);
  for (const p of parts) {
    const name = /^\s*\*{0,2}(\w+)/.exec(p)?.[1];
    if (!name || name === 'self' || name === 'cls' || name === 'request' || name === 'req') continue;
    if (DI_PARAM.test(p)) continue;
    out.push(name);
  }
  return out;
}

function assignments(lines: string[], from: number, to: number): Array<{ name: string; rhs: string; line: number }> {
  const out: Array<{ name: string; rhs: string; line: number }> = [];
  for (let i = from; i <= to && i < lines.length; i++) {
    const code = pyCode(lines[i]!);
    const m = /^\s*(\w+)\s*(?::\s*[\w.[\], |]+)?\s*(?:\+)?=(?!=)\s*(.*)$/.exec(code);
    if (m) {
      let rhs = m[2]!;
      // continuation of an open bracket
      let depth = 0;
      for (const ch of rhs) depth += '([{'.includes(ch) ? 1 : ')]}'.includes(ch) ? -1 : 0;
      let k = i;
      while (depth > 0 && k < to && k < i + 8) {
        k++;
        const more = pyCode(lines[k]!);
        rhs += ` ${more.trim()}`;
        for (const ch of more) depth += '([{'.includes(ch) ? 1 : ')]}'.includes(ch) ? -1 : 0;
      }
      out.push({ name: m[1]!, rhs, line: i });
    }
  }
  return out;
}

/**
 * URL taint of a sink argument, following one plain assignment when the argument is a bare name:
 * `url = f"https://api.github.com/repos/{owner}/{repo}"` then `client.get(url)` fixes the origin (path taint only).
 * Reassigned or appended-to names are not followed.
 */
export function pyResolvedUrlTaint(fn: PyFunction, lines: string[], lineIdx: number, expr: string, names: Set<string>): UrlTaint {
  const direct = pyUrlTaint(expr, names);
  const name = /^\s*(\w+)\s*$/.exec(expr)?.[1];
  if (direct !== 'origin' || !name) return direct;
  const asg = assignments(lines, fn.defLine + 1, lineIdx - 1).filter((a) => a.name === name);
  if (asg.length !== 1) return direct;
  if (new RegExp(`^\\s*${name}\\s*\\+=`).test(pyCode(lines[asg[0]!.line]!))) return direct;
  const via = pyUrlTaint(asg[0]!.rhs, names);
  return via === 'origin' ? direct : via;
}

/** A call to a helper whose name says it cleans or validates its argument (`safe_url(...)`, `_validated_next(...)`). */
const SANITIZER_CALL_PY_RE = /^\s*[\w.]*?(?:(?<!un)safe|sanitiz|validat|allowed|clean)\w*\s*\(/i;

/** Names inside a function that hold request data (taint-lite: direct reads, route parameters, simple propagation). */
/**
 * Calls that percent-encode every reserved character (`/`, `?`, `#`, `:`), so what they return cannot change a URL's host:
 * `urlencode(params)` and `quote_plus(x)` (plain `quote` keeps `/`, so it is not listed).
 */
const URL_ENCODER_CALL_RE = /\b(?:urlencode|urllib\.parse\.urlencode|quote_plus|urllib\.parse\.quote_plus|urlquote_plus)\s*\((?:[^()]|\([^()]*\))*\)/g;

/** The whole value is the app's own route from a named-route lookup (`reverse('name', kwargs={...})`, `url_for('view', id=x)`): a path on this site whatever the arguments. */
const ROUTE_RESOLVER_PY_RE = /^\s*(?:(?:django\.urls\.|flask\.)?(?:reverse|reverse_lazy|url_for|resolve_url))\s*\((?:[^()]|\([^()]*\))*\)\s*$/;

/**
 * `url = self._next_url(request, x)`: a helper in this file whose every `return` is the app's own named route
 * (`reverse(...)`, or a name first assigned from one and only appended to afterwards) is not user-controlled, whatever its arguments.
 */
function helperReturnsOwnRoute(lines: string[], helper: string): boolean {
  const fns = findPyFunctions(lines).filter((f) => f.name === helper);
  if (fns.length === 0) return false;
  for (const f of fns) {
    let returns = 0;
    for (let i = f.defLine + 1; i <= f.endLine && i < lines.length; i++) {
      const m = /^\s*return\s+(.+)$/.exec(pyCode(lines[i]!));
      if (!m) continue;
      returns++;
      const expr = m[1]!.trim();
      if (ROUTE_RESOLVER_PY_RE.test(expr)) continue;
      if (!/^\w+$/.test(expr)) return false;
      const firstAssign = (() => {
        for (let k = f.defLine + 1; k <= f.endLine && k < lines.length; k++) {
          const a = new RegExp(`^\\s*${expr}\\s*(?::[^=]+)?=(?!=)\\s*(.*)$`).exec(pyCode(lines[k]!));
          if (a) return a[1]!;
        }
        return null;
      })();
      if (firstAssign === null || !ROUTE_RESOLVER_PY_RE.test(firstAssign)) return false;
      // every other plain assignment must also be a route; `+=` only appends (a fragment / query string)
      for (let k = f.defLine + 1; k <= f.endLine && k < lines.length; k++) {
        const a = new RegExp(`^\\s*${expr}\\s*(?::[^=]+)?=(?!=)\\s*(.*)$`).exec(pyCode(lines[k]!));
        if (a && !ROUTE_RESOLVER_PY_RE.test(a[1]!)) return false;
      }
    }
    if (returns === 0) return false;
  }
  return true;
}

function ownRouteHelperCall(rhs: string, lines: string[]): boolean {
  const m = /^\s*(?:self\.|cls\.)?(\w+)\s*\((?:[^()]|\([^()]*\))*\)\s*$/.exec(rhs);
  return !!m && helperReturnsOwnRoute(lines, m[1]!);
}

/**
 * Redirect sanitisers defined in this project (0.8.1). A Python function counts when its body calls a known URL guard
 * (`url_has_allowed_host_and_scheme`, `is_safe_url`, ...), or when its name is about a redirect target (safe / next / redirect /
 * return / valid / clean / allowed) and its body parses the URL and checks the host (`urlsplit` / `urlparse` and `netloc`).
 * A name counts only if every definition of it in the project qualifies or never returns request data, so a same-named
 * helper elsewhere that passes the URL through keeps the finding. Examples: redash `get_next_path`, netbox
 * `safe_for_redirect` / `get_return_url`.
 */
const SANITIZER_NAME_HINT_RE = /safe|next|redirect|return|valid|clean|allowed/i;
const RETURNS_REQUEST_DATA_RE = /^\s*return\b.*\b(?:request\.(?:args|form|values|json|GET|POST|data|query_params)|unsafe\w*)\b/;
export function projectPyRedirectSanitizers(sources: ReadonlyMap<string, string>): Set<string> {
  const sanitizer = new Set<string>();
  const passesThrough = new Set<string>();
  for (const [relPath, source] of sources) {
    if (!/\.py$/i.test(relPath) || !/\bdef\s/.test(source)) continue;
    const lines = source.split(/\r?\n/);
    for (const fn of findPyFunctions(lines)) {
      const body = lines.slice(fn.defLine + 1, fn.endLine + 1).map((l) => pyCode(l));
      const text = body.join('\n');
      const callsGuard = PY_GUARD_FN.test(text);
      const checksHost = /\b(?:urlsplit|urlparse)\s*\(/.test(text) && /netloc|hostname/.test(text) && SANITIZER_NAME_HINT_RE.test(fn.name);
      if (callsGuard || checksHost) sanitizer.add(fn.name);
      else if (body.some((l) => RETURNS_REQUEST_DATA_RE.test(l))) passesThrough.add(fn.name);
    }
  }
  for (const n of [...sanitizer]) if (passesThrough.has(n) || /^(?:__\w+__|get|post|put|patch|delete|dispatch|redirect)$/.test(n)) sanitizer.delete(n);
  return sanitizer;
}

function callsSanitizer(rhs: string, sanitizers: ReadonlySet<string> | undefined): boolean {
  if (!sanitizers || sanitizers.size === 0) return false;
  const m = /^\s*(?:await\s+)?(?:[\w]+\.)*(\w+)\s*\(/.exec(rhs);
  return !!m && sanitizers.has(m[1]!);
}

export function pyTaintedNames(fn: PyFunction, lines: string[], sanitizers?: ReadonlySet<string>): Set<string> {
  const names = new Set<string>();
  if (isRouteFunction(fn)) for (const p of routeParams(fn)) names.add(p);
  const asg = assignments(lines, fn.defLine + 1, fn.endLine);
  for (let round = 0; round < 3; round++) {
    for (const a of asg) {
      if (names.has(a.name)) continue;
      const rhs = a.rhs.replace(URL_ENCODER_CALL_RE, '0');
      if (SOURCE_RE.test(rhs) || mentionsName(rhs, names)) {
        // `int(x)`, and the app's own cleaners: `next_url = _safe_next_url(request.args.get("next"))`
        if (!/^\s*(?:int|float|bool|len|Decimal|uuid\.UUID|UUID)\s*\(/.test(a.rhs) && !SANITIZER_CALL_PY_RE.test(a.rhs) && !ROUTE_RESOLVER_PY_RE.test(a.rhs) && !ownRouteHelperCall(a.rhs, lines) && !callsSanitizer(a.rhs, sanitizers)) names.add(a.name);
      }
    }
  }
  return names;
}

export function mentionsName(text: string, names: Set<string>): boolean {
  for (const n of names) if (new RegExp(`(?<![\\w.])${n}\\b(?!\\s*=[^=])`).test(text)) return true;
  return false;
}

function splitTopLevel(text: string, sep: string): string[] {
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
    if (ch === '"' || ch === "'") {
      q = ch;
      cur += ch;
      continue;
    }
    if ('([{'.includes(ch)) depth++;
    else if (')]}'.includes(ch)) depth--;
    if (ch === sep && depth === 0) {
      parts.push(cur);
      cur = '';
    } else cur += ch;
  }
  parts.push(cur);
  return parts;
}

function isTaintedPy(expr: string, names: Set<string>): boolean {
  return SOURCE_RE.test(expr) || mentionsName(expr, names);
}

/** How much of a URL expression the user controls (Python). */
export function pyUrlTaint(exprText: string, names: Set<string>): UrlTaint {
  const expr = exprText.trim();
  if (!expr) return 'none';
  // f-string
  const f = /^[rR]?[fF][rR]?(["'])(.*)\1$/s.exec(expr);
  if (f) return templateTaint(f[2]!, /\{([^{}]*)\}/g, names);
  // "..." % x  /  "...".format(x)
  const fmt = /^(["'])(.*?)\1\s*(?:%|\.format\s*\()/s.exec(expr);
  if (fmt) {
    const rest = expr.slice(fmt[0].length);
    if (!isTaintedPy(rest, names)) return 'none';
    const text = fmt[2]!;
    const at = text.search(/%[sdr]|\{[^}]*\}/);
    const prefix = at < 0 ? text : text.slice(0, at);
    return prefixFixesOrigin(prefix) ? 'path' : 'origin';
  }
  // concatenation
  const terms = splitTopLevel(expr, '+').map((t) => t.trim());
  // url_for(...) / reverse(...) + "#tab": the app's own route, whatever its arguments.
  if (terms.length > 1 && /^(?:flask\.)?(?:url_for|reverse|reverse_lazy)\s*\(/.test(terms[0]!)) return terms.slice(1).some((t) => isTaintedPy(t, names)) ? 'path' : 'none';
  if (terms.length > 1) {
    let prefix = '';
    for (let i = 0; i < terms.length; i++) {
      const lit = /^(["'])(.*)\1$/s.exec(terms[i]!);
      if (lit) {
        prefix += lit[2];
        continue;
      }
      if (isTaintedPy(terms[i]!, names)) return prefixFixesOrigin(prefix) ? 'path' : 'origin';
      return terms.slice(i + 1).some((t) => isTaintedPy(t, names)) ? 'path' : 'none';
    }
    return 'none';
  }
  if (/^(["'])(.*)\1$/s.test(expr)) return 'none';
  // pass-through wrappers and plain reads
  const wrapped = /^(?:str|unquote|unquote_plus|urllib\.parse\.unquote|url_unquote)\s*\((.*)\)$/s.exec(expr);
  if (wrapped) return pyUrlTaint(wrapped[1]!, names);
  const call = /^([\w.]+)\s*\(/.exec(expr);
  if (call && call[1]!.split('.')[0] !== 'request' && !names.has(call[1]!.split('.')[0]!)) return 'none'; // unknown function: no propagation
  const method = /^(.*?)\.(?:strip|lower|upper|rstrip|lstrip|replace|get|decode)\s*\(.*\)$/s.exec(expr);
  if (method && !/^(?:requests|httpx|urllib)\b/.test(method[1]!)) {
    return isTaintedPy(method[1]!, names) ? 'origin' : 'none';
  }
  if (/^[\w.[\]'"]+$/.test(expr)) return isTaintedPy(expr, names) ? 'origin' : 'none';
  if (/^\w+\s*\(.*\)$/.test(expr)) return 'none'; // unknown function: no propagation
  return /^(?:\(.*\)|[\w.[\]'"]+(?:\s+if\s+.*\s+else\s+.*)?)$/s.test(expr) && isTaintedPy(expr, names) ? 'origin' : 'none';
}

function templateTaint(body: string, re: RegExp, names: Set<string>): UrlTaint {
  const first = body.search(/\{/);
  if (first < 0) return 'none';
  const prefix = body.slice(0, first);
  const m = /\{([^{}]*)\}/.exec(body.slice(first));
  if (!m) return 'none';
  const firstTainted = isTaintedPy(m[1]!.replace(URL_ENCODER_CALL_RE, '0'), names);
  const rest = body.slice(first + m[0].length);
  if (firstTainted) return prefixFixesOrigin(prefix) ? 'path' : 'origin';
  void re;
  return /\{[^{}]*\}/.test(rest) && [...rest.matchAll(/\{([^{}]*)\}/g)].some((mm) => isTaintedPy(mm[1]!.replace(URL_ENCODER_CALL_RE, '0'), names)) ? 'path' : 'none';
}

const PY_GUARD_FN = /\b(?:url_has_allowed_host_and_scheme|is_safe_url|is_safe_redirect|safe_redirect|is_safe_redirect_url|validate_(?:redirect|url|host)\w*|is_allowed\w*|is_trusted\w*|check_(?:redirect|url|host)\w*|allowed_(?:host|url|redirect)\w*|assert_safe\w*|is_valid_redirect\w*|is_internal\w*|is_private\w*|ssrf\w*)\s*\(/i;
const PY_ALLOW_WORDS = /\b(?:ALLOWED\w*|allowed\w*|WHITELIST\w*|whitelist\w*|allowlist\w*|ALLOWLIST\w*|TRUSTED\w*|trusted\w*|safe_hosts?)\b/;

/** A check on the sink's value before the sink, inside the function. */
export function pyGuard(lines: string[], fn: PyFunction, sinkLine: number, argText: string, names: Set<string>, mode: 'redirect' | 'request', sanitizers?: ReadonlySet<string>): 'none' | 'weak' | 'strong' {
  // derived names: tainted names mentioned in the argument plus names built from them
  const keys = new Set<string>();
  for (const n of names) if (new RegExp(`(?<![\\w.])${n}\\b`).test(argText)) keys.add(n);
  if (SOURCE_RE.test(argText)) {
    for (const m of argText.matchAll(/request\.(?:args|form|GET|POST|values|json)(?:\.get\(\s*|\[\s*)(["'])(\w+)\1/g)) keys.add(m[2]!);
  }
  const asg = assignments(lines, fn.defLine + 1, sinkLine);
  for (let round = 0; round < 3; round++) {
    for (const a of asg) {
      if (keys.has(a.name)) continue;
      if ([...keys].some((k) => new RegExp(`(?<![\\w.])${k}\\b`).test(a.rhs))) keys.add(a.name);
    }
    // upstream: the argument's own sources
    for (const a of asg) {
      if (keys.has(a.name) && !SOURCE_RE.test(a.rhs)) for (const n of names) if (new RegExp(`(?<![\\w.])${n}\\b`).test(a.rhs)) keys.add(n);
    }
  }
  if (keys.size === 0) return 'none';
  const touches = (t: string): boolean => [...keys].some((k) => new RegExp(`(?<![\\w.])${k}\\b`).test(t));
  let best: 'none' | 'weak' | 'strong' = 'none';
  let relStart = false;
  let notDouble = false;
  for (let i = fn.defLine + 1; i < sinkLine; i++) {
    const code = pyCode(lines[i]!);
    if (!touches(code) && !/\.netloc|\.hostname/.test(code)) continue;
    if (PY_GUARD_FN.test(code) && touches(code)) best = 'strong';
    else if (sanitizers && sanitizers.size > 0 && [...code.matchAll(/(\w+)\s*\(/g)].some((mm) => sanitizers.has(mm[1]!)) && touches(code)) best = 'strong';
    else if (/\b(?:netloc|hostname)\b\s*(?:==|!=|in\b|not\s+in\b)/.test(code) || /\b(?:==|in)\s*[\w.]*\b(?:netloc|hostname)\b/.test(code)) best = 'strong';
    else if (/\bnot\s+[\w.()'" ]*\.netloc\b|\.netloc\s*==\s*(["'])\1/.test(code)) best = 'strong';
    else if (/\bin\s+[\w.]*(?:ALLOWED|allowed|WHITELIST|whitelist|allowlist|ALLOWLIST|TRUSTED|trusted)\w*/.test(code) || (PY_ALLOW_WORDS.test(code) && /\b(?:in|==|not in)\b/.test(code))) best = 'strong';
    else if (/\bin\s*[[({]\s*["']/.test(code) && touches(code)) best = 'strong';
    else if (/\.startswith\s*\(\s*(["'])\/\1\s*\)/.test(code) || /\.startswith\s*\(\s*(["'])\/\1\s*\)/.test(code.replace(/\.startswith\s*\(\s*\(?\s*(["'])\/\/\1/g, ''))) {
      relStart = true;
      if (/\.startswith\s*\(\s*\(?\s*(["'])\/\/\1/.test(code) || /\.startswith\s*\(\s*(["'])\/\\\\?\1/.test(code)) notDouble = true;
    } else if (/\.startswith\s*\(\s*\(?\s*(["'])\/\/\1/.test(code) || /\.startswith\s*\(\s*(["'])\/\\\\?\1/.test(code)) notDouble = true;
    else if (/\.startswith\s*\(\s*(["'])https?:\/\/[^"']+\1/.test(code)) {
      const lit = /\.startswith\s*\(\s*(["'])(https?:\/\/[^"']+)\1/.exec(code)![2]!;
      if (best === 'none') best = /^https?:\/\/[^/]+\/./.test(lit) || /\/$/.test(lit) ? 'strong' : 'weak';
    }
  }
  if (mode === 'redirect' && relStart) {
    if (notDouble) best = 'strong';
    else if (best === 'none') best = 'weak';
  }
  return best;
}
