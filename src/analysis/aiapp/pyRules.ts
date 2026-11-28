/** Python AI-app rules (line/statement based): system-prompt injection, output to sink, route abuse, RAG filters. */
import type { Finding } from '../../types';
import { noMaxTokens, outputToSink, ragNoFilter, routeNoAuthOrLimit, systemPromptInjection } from './findings';
import type { ProjectProtection } from './routes';

interface Stmt {
  line: number;
  text: string;
}

interface PyFunc {
  name: string;
  line: number;
  decorators: string;
  params: string;
  stmts: Stmt[];
  text: string;
  isRoute: boolean;
}

const ROUTE_DECORATOR_RE = /^\s*@\s*\w+(?:\.\w+)*\.(?:get|post|put|patch|delete|route|api_route|websocket)\s*\(/;

/** Statements of a source block: logical lines joined across brackets and triple-quoted strings; comments removed. */
function statements(lines: string[], firstLine: number): Stmt[] {
  const out: Stmt[] = [];
  let cur = '';
  let curLine = firstLine;
  let depth = 0;
  let quote: string | null = null;
  for (let li = 0; li < lines.length; li++) {
    const raw = lines[li] ?? '';
    if (cur === '' && quote === null) curLine = firstLine + li;
    let code = '';
    for (let i = 0; i < raw.length; i++) {
      const c = raw[i] ?? '';
      if (quote) {
        if (c === '\\') {
          code += c + (raw[i + 1] ?? '');
          i++;
          continue;
        }
        if (raw.startsWith(quote, i)) {
          code += quote;
          i += quote.length - 1;
          quote = null;
          continue;
        }
        code += c;
        continue;
      }
      if (c === '#') break;
      if (c === '"' || c === "'") {
        const q = raw.startsWith(c.repeat(3), i) ? c.repeat(3) : c;
        quote = q;
        code += q;
        i += q.length - 1;
        continue;
      }
      if ('([{'.includes(c)) depth++;
      else if (')]}'.includes(c)) depth = Math.max(0, depth - 1);
      code += c;
    }
    // A single-quote string cannot span lines (unless the line ends with a backslash).
    if (quote && quote.length === 1 && !raw.endsWith('\\')) quote = null;
    cur += (cur ? '\n' : '') + code;
    if (depth === 0 && quote === null && !/\\\s*$/.test(code)) {
      if (cur.trim()) out.push({ line: curLine, text: cur });
      cur = '';
    }
  }
  if (cur.trim()) out.push({ line: curLine, text: cur });
  return out;
}

function indentOf(l: string): number {
  const m = /^[ \t]*/.exec(l);
  return m ? m[0].replace(/\t/g, '    ').length : 0;
}

function splitFunctions(lines: string[]): PyFunc[] {
  const funcs: PyFunc[] = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)(?:async\s+)?def\s+(\w+)\s*\(/.exec(lines[i] ?? '');
    if (!m) continue;
    const ind = indentOf(lines[i] ?? '');
    // signature may span lines
    let sigEnd = i;
    let sig = lines[i] ?? '';
    while (!/\)\s*(?:->[^:]*)?:\s*(?:#.*)?$/.test(sig) && sigEnd + 1 < lines.length && sigEnd - i < 30) sig += '\n' + (lines[++sigEnd] ?? '');
    const paramsText = sig.slice(sig.indexOf('(') + 1, sig.lastIndexOf(')'));
    let end = sigEnd + 1;
    while (end < lines.length && ((lines[end] ?? '').trim() === '' || indentOf(lines[end] ?? '') > ind)) end++;
    const decos: string[] = [];
    for (let d = i - 1; d >= 0 && /^\s*@/.test(lines[d] ?? ''); d--) decos.unshift(lines[d] ?? '');
    const body = lines.slice(sigEnd + 1, end);
    funcs.push({
      name: m[2] ?? '',
      line: i + 1,
      decorators: decos.join('\n'),
      params: paramsText,
      stmts: statements(body, sigEnd + 2),
      text: body.join('\n'),
      isRoute: decos.some((d) => ROUTE_DECORATOR_RE.test(d)),
    });
  }
  return funcs;
}

function splitParams(params: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (const c of params) {
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) depth--;
    if (c === ',' && depth === 0) {
      out.push(cur);
      cur = '';
    } else cur += c;
  }
  if (cur.trim()) out.push(cur);
  return out;
}

const SKIP_PARAMS = /^(?:self|cls|request|response|req|resp|db|session|background_tasks|current_user|user|current_active_user|settings|client|openai_client)$/;

function routeParams(f: PyFunc): string[] {
  return splitParams(f.params)
    .map((p) => p.trim())
    .filter((p) => !/Depends\(|Security\(|Request\b|Response\b|BackgroundTasks|Session\b/.test(p))
    .map((p) => /^\*{0,2}(\w+)/.exec(p)?.[1] ?? '')
    .filter((n) => n && !SKIP_PARAMS.test(n));
}

/** Expression text reduced to the parts that can carry data: plain strings dropped, f-string `{...}` kept, safe wrappers removed. */
function dataText(expr: string): string {
  let out = '';
  let i = 0;
  while (i < expr.length) {
    const c = expr[i] ?? '';
    const fm = /^([rbRB]?[fF][rbRB]?)(["'])/.exec(expr.slice(i, i + 4));
    const pm = fm ? null : /^([rubRUB]{0,2})(["'])/.exec(expr.slice(i, i + 3));
    const m = fm ?? pm;
    if (m && (i === 0 || !/[\w]/.test(expr[i - 1] ?? '') || m[1] === '')) {
      const qStart = i + (m[1] ?? '').length;
      const q = expr.startsWith((m[2] ?? '').repeat(3), qStart) ? (m[2] ?? '').repeat(3) : m[2] ?? '"';
      let j = qStart + q.length;
      let body = '';
      while (j < expr.length && !expr.startsWith(q, j)) {
        if (expr[j] === '\\') {
          j += 2;
          continue;
        }
        body += expr[j++] ?? '';
      }
      i = j + q.length;
      if (fm) for (const e of body.matchAll(/\{([^{}]+)\}/g)) out += ' ' + (e[1] ?? '');
      continue;
    }
    out += c;
    i++;
  }
  return out
    .replace(/\b(?:sanitize\w*|escape\w*|validate\w*|clean\w*|quote\w*|bleach\.\w+|int|float|bool|len|allowed\w*|html\.escape|shlex\.quote)\s*\((?:[^()]|\([^()]*\))*\)/gi, ' ')
    .replace(/\.get\(\s*([^,()]+)\s*,\s*[^()]*\)/g, (_m, k: string) => `.get(${k})`);
}

function identsIn(text: string): string[] {
  return [...text.matchAll(/(?<![\w.])[A-Za-z_]\w*/g)].map((m) => m[0]);
}

const PY_USER_SRC = /\brequest\.(?:args|form|json|values|GET|POST|data|query_params|headers|cookies|files|get_json\s*\()|\bawait\s+request\.(?:json|form|body)\s*\(|\brequest\.get_json\s*\(|\bflask\.request\./;
const PY_LLM_CALL = /\.chat\.completions\.create\s*\(|\.completions\.create\s*\(|\.messages\.(?:create|stream)\s*\(|\.responses\.create\s*\(|\bChatCompletion\.(?:a?create)\s*\(|(?<![\w.])a?completion\s*\(|\.generate_content(?:_async)?\s*\(|\.invoke\s*\(|\.ainvoke\s*\(|\.embeddings\.create\s*\(|\.chat\s*\(\s*(?:model|messages)/;
const PY_MODEL_SRC = /\.choices\b|\.output_text\b|\.content\s*\[\s*\d+\s*\]\s*\.text|\.message\.content|\.completion\b/;

function isTainted(expr: string, set: Set<string>, srcRe: RegExp): boolean {
  const d = dataText(expr);
  if (srcRe.test(d)) return true;
  return identsIn(d).some((id) => set.has(id));
}

/** Enclosing bracketed segment around an index (the dict / call it sits in), or the statement itself. */
function enclosing(text: string, idx: number): string {
  let depth = 0;
  let start = -1;
  for (let i = idx; i >= 0; i--) {
    const c = text[i] ?? '';
    if (')]}'.includes(c)) depth++;
    else if ('([{'.includes(c)) {
      if (depth === 0) {
        start = i;
        break;
      }
      depth--;
    }
  }
  if (start < 0) return text;
  depth = 0;
  for (let i = start; i < text.length; i++) {
    const c = text[i] ?? '';
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) {
      depth--;
      if (depth === 0) return text.slice(start, i + 1);
    }
  }
  return text.slice(start);
}

/** Argument expression that follows `name=` up to the next top-level comma / closing bracket. */
function kwargValue(text: string, from: number): string {
  let depth = 0;
  for (let i = from; i < text.length; i++) {
    const c = text[i] ?? '';
    if ('([{'.includes(c)) depth++;
    else if (')]}'.includes(c)) {
      if (depth === 0) return text.slice(from, i);
      depth--;
    } else if (c === ',' && depth === 0) return text.slice(from, i);
  }
  return text.slice(from);
}

const ASSIGN_RE = /^\s*([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*(?::[^=\n]+)?\s*(\+?=)(?!=)\s*([\s\S]+)$/;
const PY_GUARD_RE = /allow|whitelist|valid|sanitiz|startswith|escape|\bin\s+(?:ALLOWED|SAFE)|readonly|read_only/i;

export function scanPyFile(relPath: string, source: string): Finding[] {
  const lines = source.split('\n').map((l) => l.replace(/\r$/, ''));
  const out: Finding[] = [];
  for (const fn of splitFunctions(lines)) {
    const user = new Set<string>(fn.isRoute ? routeParams(fn) : []);
    const model = new Set<string>();
    for (const s of fn.stmts) {
      const a = ASSIGN_RE.exec(s.text);
      const rhs = a ? a[3] ?? '' : s.text;
      // for chunk in stream:
      const loop = /^\s*(?:async\s+)?for\s+([\w, ]+?)\s+in\s+([\s\S]+?):\s*$/.exec(s.text);
      const loopVars = (loop?.[1] ?? '').split(',').map((x) => x.trim());
      const loopIter = loop?.[2] ?? '';
      if (loop && (PY_LLM_CALL.test(loopIter) || isTainted(loopIter, model, PY_MODEL_SRC))) for (const n of loopVars) model.add(n);
      if (loop && isTainted(loopIter, user, PY_USER_SRC)) for (const n of loopVars) user.add(n);
      const isModelExpr = PY_LLM_CALL.test(dataText(rhs)) || isTainted(rhs, model, PY_MODEL_SRC);

      // Sinks run on the statement before its own assignment is recorded.
      pySystemPrompt(relPath, lines, s, user, out);
      pySinks(relPath, lines, fn, s, model, out);

      if (a) {
        const names = (a[1] ?? '').split(',').map((x) => x.trim());
        if (isTainted(rhs, user, PY_USER_SRC)) for (const n of names) user.add(n);
        if (isModelExpr) for (const n of names) model.add(n);
        else if (a[2] === '=' && !isTainted(rhs, model, PY_MODEL_SRC)) for (const n of names) model.delete(n);
      }
    }
    pyRag(relPath, lines, fn, out);
  }
  return dedupe(out);
}

function pySystemPrompt(relPath: string, lines: string[], s: Stmt, user: Set<string>, out: Finding[]): void {
  const t = s.text;
  const report = (where: string): void => void out.push(systemPromptInjection(relPath, s.line, lines, where));
  for (const m of t.matchAll(/["']role["']\s*:\s*["'](?:system|developer)["']|\brole\s*=\s*["'](?:system|developer)["']/g)) {
    if (isTainted(enclosing(t, m.index ?? 0), user, PY_USER_SRC)) {
      report('a `role: system` message');
      return;
    }
  }
  for (const m of t.matchAll(/(?<![\w.])system(?:_prompt|_instruction)?\s*=\s*(?!=)/g)) {
    if (isTainted(kwargValue(t, (m.index ?? 0) + m[0].length), user, PY_USER_SRC)) {
      report('the `system` argument of an LLM call');
      return;
    }
  }
  for (const m of t.matchAll(/\bSystemMessage(?:PromptTemplate)?(?:\.from_template)?\s*\(|\(\s*["']system["']\s*,/g)) {
    if (isTainted(enclosing(t, (m.index ?? 0) + m[0].length - 1), user, PY_USER_SRC)) {
      report('a system message');
      return;
    }
  }
}

function pySinks(relPath: string, lines: string[], fn: PyFunc, s: Stmt, model: Set<string>, out: Finding[]): void {
  const t = s.text;
  const modelArg = (argText: string): boolean => isTainted(argText, model, PY_MODEL_SRC) || (PY_LLM_CALL.test(dataText(argText)) && PY_MODEL_SRC.test(dataText(argText)));
  const guarded = PY_GUARD_RE.test(fn.text);
  const check = (re: RegExp, kind: string, label: string, needsNoGuard = false): void => {
    for (const m of t.matchAll(re)) {
      const arg = kwargValue(t, (m.index ?? 0) + m[0].length);
      if (modelArg(arg) && !(needsNoGuard && guarded)) {
        out.push(outputToSink(relPath, s.line, lines, kind, label));
        return;
      }
    }
  };
  check(/(?<![\w.])(?:eval|exec)\s*\(/g, 'code', 'eval()/exec()');
  check(/\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)\s*\(/g, 'command', 'a shell command');
  check(/\.(?:execute|executescript|raw)\s*\(/g, 'sql', 'a SQL execute() call', true);
  check(/(?<![\w.])(?:render_template_string|Markup)\s*\(|\bHTMLResponse\s*\(\s*(?:content\s*=)?/g, 'html', 'raw HTML output');
  check(/\b(?:requests|httpx)\.(?:get|post|put|request|head)\s*\(|\burlopen\s*\(/g, 'ssrf', 'an outgoing HTTP request', true);
  check(/\bshutil\.rmtree\s*\(|\bos\.(?:remove|unlink|rename)\s*\(/g, 'file', 'a file operation', true);
}

const PY_AUTH_RE = /signature|hmac|webhook_secret|cron_secret|Depends\(\s*\w*(?:auth|user|token|jwt|current|verify|security|api_?key|oauth|session)\w*|login_required|jwt_required|require_auth|requires_auth|auth_required|@\w*auth\w*|\bauthorization\b|current_user|get_current|verify_token|HTTPBearer|OAuth2|APIKey(?:Header|Query)|\bSecurity\s*\(|api_key|x-api-key|\bsession\b|clerk|jwt\.decode|flask_login|flask_jwt/i;
const PY_LIMIT_RE = /limiter|rate_?limit|ratelimit|slowapi|RateLimiter|throttl|flask_limiter|\bquota\b|usage_?limit|credits/i;
const PY_MAX_TOKENS_RE = /max_tokens|max_completion_tokens|max_output_tokens|maxTokens|max_new_tokens|num_predict/;

/** Project-wide protection hints from one Python file (global middleware, router-level dependencies). */
export function pyProjectProtection(source: string): ProjectProtection {
  const mw = [...source.matchAll(/(?:add_middleware|before_request|include_router|APIRouter|app\.use)\s*\(([^)]*(?:\([^)]*\)[^)]*)*)\)/g)].map((m) => m[1]).join(' ');
  const deps = [...source.matchAll(/dependencies\s*=\s*\[([^\]]*)\]/g)].map((m) => m[1]).join(' ');
  return {
    auth: PY_AUTH_RE.test(deps) || /add_middleware\([^)]*(?:auth|jwt|session)/i.test(mw) || /@\w+\.before_request[\s\S]{0,300}(?:auth|token|session)/i.test(source),
    limit: PY_LIMIT_RE.test(deps) || /add_middleware\([^)]*(?:limit|throttl)/i.test(mw) || /SlowAPIMiddleware|\bLimiter\s*\(/.test(source) && /default_limits|add_middleware/.test(source),
  };
}

export function pyRouteFindings(relPath: string, source: string, project: ProjectProtection): Finding[] {
  const lines = source.split('\n').map((l) => l.replace(/\r$/, ''));
  const funcs = splitFunctions(lines);
  const llmFns = new Set(funcs.filter((f) => PY_LLM_CALL.test(dataText(f.text))).map((f) => f.name));
  for (let changed = true; changed; ) {
    changed = false;
    for (const f of funcs) {
      if (!llmFns.has(f.name) && [...llmFns].some((n) => new RegExp(`(?<![\\w.])${n}\\s*\\(`).test(f.text))) {
        llmFns.add(f.name);
        changed = true;
      }
    }
  }
  const fileHint = pyProjectProtection(source);
  const out: Finding[] = [];
  for (const f of funcs) {
    if (!f.isRoute || !llmFns.has(f.name)) continue;
    const whole = `${f.decorators}\n${f.params}\n${f.text}`;
    if (project.auth || fileHint.auth || PY_AUTH_RE.test(whole)) continue;
    if (project.limit || fileHint.limit || PY_LIMIT_RE.test(whole)) continue;
    const call = f.stmts.find((s) => PY_LLM_CALL.test(dataText(s.text)));
    const line = call?.line ?? f.line;
    out.push(routeNoAuthOrLimit(relPath, line, lines));
    if (call && !/embeddings/.test(call.text) && !PY_MAX_TOKENS_RE.test(f.text)) out.push(noMaxTokens(relPath, line, lines));
  }
  return out;
}

const PY_USER_ID_RE = /\bcurrent_user\b|\buser_id\b|\buser\.id\b|\brequest\.user\b|\btenant\b|\borg_id\b|\bworkspace_id\b/;
const PY_TENANT_RE = /\b(?:user|tenant|org|organization|owner|account|workspace|team|customer)_?id\b|\bowner\b|\btenant\b|\bnamespace\b/i;

function pyRag(relPath: string, lines: string[], fn: PyFunc, out: Finding[]): void {
  if (!PY_USER_ID_RE.test(`${fn.params}\n${fn.text}`)) return;
  for (const s of fn.stmts) {
    const t = s.text;
    for (const m of t.matchAll(/\.(similarity_search(?:_with_score|_by_vector)?|max_marginal_relevance_search)\s*\(/g)) {
      const args = enclosing(t, (m.index ?? 0) + m[0].length - 1);
      if (!/\b(?:filter|where|namespace)\s*=|\bfilter\b/.test(args)) out.push(ragNoFilter(relPath, s.line, lines, `\`${m[1]}()\``));
    }
    for (const m of t.matchAll(/\.query\s*\(/g)) {
      const args = enclosing(t, (m.index ?? 0) + m[0].length - 1);
      if (/\b(?:vector|query_vector|query_embeddings|query_embedding)\s*=/.test(args) && !/\b(?:filter|where|namespace)\s*=/.test(args)) out.push(ragNoFilter(relPath, s.line, lines, 'A vector `query()`'));
    }
    if (/<=>|<->|<#>/.test(t) && /order\s+by/i.test(t) && /\bselect\b/i.test(t) && !PY_TENANT_RE.test(t)) out.push(ragNoFilter(relPath, s.line, lines, 'A pgvector distance query'));
  }
}

function dedupe(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  return findings.filter((x) => {
    const k = `${x.rule}:${x.line}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
