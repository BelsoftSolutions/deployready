/** Rule 5 (JS): HTTP routes that call a paid LLM API with no auth check and no rate limit. */
import type { Finding } from '../../types';
import type { N } from './ast';
import { hasDirective, isFunction, isMember, lineOf, memberProp, objProp, propValue, rootName, unwrap, walk } from './ast';
import { noMaxTokens, routeNoAuthOrLimit } from './findings';
import { loadJsFile, makeTaint, namesIn, type JsFile } from './jsRules';
import { LLMRES, PAID, programScope } from './taint';

export const AUTH_RE = /auth|session|signature|hmac|secret|verif|jwt|bearer|clerk|api[-_]?key|getToken|verifyToken|accessToken|idToken|getUser|currentUser|passport|supabase\.auth|isAdmin|requireUser|protect/i;
export const LIMIT_RE = /rate[-_ ]?limit|ratelimit|limiter|throttl|slowdown|quota|arcjet|checkBotId|botid|turnstile|recaptcha|captcha|usage[-_ ]?limit|messageCount|checkUsage|credits|unkey/i;
const MAX_TOKENS_KEYS = /^(?:max_?tokens|maxOutputTokens|max_output_tokens|max_completion_tokens|maxCompletionTokens|maxTokensToSample|max_new_tokens|num_predict)$/i;

export interface ProjectProtection {
  /** Auth / rate limiting seen in project middleware or a global `app.use(...)`. */
  auth: boolean;
  limit: boolean;
}

const VERBS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
const ROUTER_ROOTS = new Set(['app', 'router', 'server', 'api', 'fastify', 'route', 'routes', 'hono', 'r', 'v1', 'apiRouter']);
const ROUTE_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'all']);

interface Handler {
  fn: N;
  /** Names seen in middleware arguments of the registration call. */
  extraNames: string;
}

function findHandlers(f: JsFile): Handler[] {
  const out: Handler[] = [];
  const isRouteFile = /(?:^|\/)route\.[cm]?[jt]sx?$/.test(f.relPath) && /(?:^|\/)app\//.test(f.relPath);
  const isPagesApi = /(?:^|\/)pages\/api\//.test(f.relPath);
  const serverActions = hasDirective(f.program, 'use server');
  const exportedFn = (decl: N): N | null => {
    if (!decl) return null;
    if (decl.type === 'FunctionDeclaration') return decl;
    if (decl.type === 'VariableDeclaration') {
      const init = unwrap(decl.declarations[0]?.init);
      return isFunction(init) ? init : null;
    }
    return null;
  };
  const nameOf = (decl: N): string => (decl.type === 'FunctionDeclaration' ? decl.id?.name ?? '' : decl.declarations?.[0]?.id?.name ?? '');
  for (const stmt of f.program.body) {
    if (stmt.type === 'ExportNamedDeclaration' && stmt.declaration) {
      const fn = exportedFn(stmt.declaration);
      if (!fn) continue;
      const name = nameOf(stmt.declaration);
      if ((isRouteFile && VERBS.has(name)) || serverActions || (/^handler$/.test(name) && !isRouteFile)) out.push({ fn, extraNames: '' });
    } else if (stmt.type === 'ExportDefaultDeclaration' && isPagesApi) {
      const d = stmt.declaration;
      const fn = isFunction(d) ? d : d.type === 'Identifier' ? f.fnByName.get(d.name) : null;
      if (fn) out.push({ fn, extraNames: '' });
    } else if (stmt.type === 'ExportDefaultDeclaration' && (stmt.declaration.type === 'ObjectExpression')) {
      // Cloudflare / Bun style: export default { fetch(req) {...} }
      const p = objProp(stmt.declaration, 'fetch');
      const fn = p ? (p.type === 'ObjectMethod' ? p : unwrap(propValue(p))) : null;
      if (isFunction(fn)) out.push({ fn, extraNames: '' });
    }
  }
  walk(f.program, (n) => {
    if (n.type !== 'CallExpression') return;
    const callee = unwrap(n.callee);
    const args: N[] = n.arguments.map((a: N) => unwrap(a));
    if (isMember(callee) && ROUTE_METHODS.has(memberProp(callee) ?? '') && ROUTER_ROOTS.has(rootName(callee) ?? '')) {
      const first = args[0];
      if (first && (first.type === 'StringLiteral' || first.type === 'TemplateLiteral' || first.type === 'RegExpLiteral') && args.length >= 2) {
        const last = args[args.length - 1];
        const fn = isFunction(last) ? last : last?.type === 'Identifier' ? f.fnByName.get(last.name) : null;
        if (fn) out.push({ fn, extraNames: args.slice(1, -1).map((a) => namesIn(a)).join(' ') });
      }
    } else if ((callee?.type === 'Identifier' && callee.name === 'serve') || (isMember(callee) && memberProp(callee) === 'serve' && /^(?:Deno|Bun)$/.test(rootName(callee) ?? ''))) {
      const a = args[0];
      const fn = isFunction(a) ? a : a?.type === 'Identifier' ? f.fnByName.get(a.name) : a?.type === 'ObjectExpression' ? unwrap(propValue(objProp(a, 'fetch'))) ?? null : null;
      if (isFunction(fn)) out.push({ fn, extraNames: '' });
    }
  });
  return out;
}

/** Global `app.use(...)` middleware names in a file. */
export function globalUseNames(program: N): string {
  const names: string[] = [];
  walk(program, (n) => {
    if (n.type === 'CallExpression' && isMember(unwrap(n.callee)) && memberProp(unwrap(n.callee)) === 'use') names.push(n.arguments.map((a: N) => namesIn(a)).join(' '));
  });
  return names.join(' ');
}

export function routeFindingsJs(relPath: string, source: string, project: ProjectProtection): Finding[] {
  const f = loadJsFile(relPath, source);
  if (!f) return [];
  const handlers = findHandlers(f);
  if (handlers.length === 0) return [];

  const taint = makeTaint(f);
  const paid = new Map<N, N[]>();
  const localCalls = new Map<N, Set<string>>();
  taint.analyze(f.program, programScope(), (node, scope) => {
    if (node.type !== 'CallExpression' || !scope.fn) return;
    const callee = unwrap(node.callee);
    if (callee?.type === 'Identifier' && f.fnByName.has(callee.name)) {
      const s = localCalls.get(scope.fn) ?? new Set<string>();
      s.add(callee.name);
      localCalls.set(scope.fn, s);
    }
    if (taint.taintOf(node, scope) & (LLMRES | PAID)) {
      const list = paid.get(scope.fn) ?? [];
      list.push(node);
      paid.set(scope.fn, list);
    }
  });

  // A function "calls the LLM" directly or through same-file helpers (fixpoint over the local call graph).
  const callsLlm = new Set<N>(paid.keys());
  for (let changed = true; changed; ) {
    changed = false;
    for (const [fn, names] of localCalls) {
      if (callsLlm.has(fn)) continue;
      if ([...names].some((n) => callsLlm.has(f.fnByName.get(n)))) {
        callsLlm.add(fn);
        changed = true;
      }
    }
  }
  const llmCallsIn = (fn: N, seen = new Set<N>()): N[] => {
    if (seen.has(fn)) return [];
    seen.add(fn);
    const direct = paid.get(fn) ?? [];
    const via = [...(localCalls.get(fn) ?? [])].flatMap((n) => (f.fnByName.get(n) ? llmCallsIn(f.fnByName.get(n), seen) : []));
    return [...direct, ...via];
  };

  const fileGlobal = globalUseNames(f.program);
  const fileAuth = AUTH_RE.test(fileGlobal);
  const fileLimit = LIMIT_RE.test(fileGlobal);
  const out: Finding[] = [];
  const reported = new Set<N>();
  for (const h of handlers) {
    if (reported.has(h.fn) || !callsLlm.has(h.fn)) continue;
    reported.add(h.fn);
    // Names in the handler plus the same-file helpers it calls (an auth check inside `getSessionOrThrow()` counts).
    const reach = new Set<N>([h.fn]);
    for (const n of localCalls.get(h.fn) ?? []) {
      const fn = f.fnByName.get(n);
      if (fn) reach.add(fn);
    }
    const names = [...reach].map((fn) => namesIn(fn)).join(' ') + ' ' + h.extraNames;
    if (project.auth || fileAuth || AUTH_RE.test(names)) continue;
    if (project.limit || fileLimit || LIMIT_RE.test(names)) continue;
    const calls = llmCallsIn(h.fn);
    const first = calls.sort((a, b) => a.start - b.start)[0];
    if (!first) continue;
    out.push(routeNoAuthOrLimit(relPath, lineOf(first), f.lines));
    const hasMax = [...reach].some((fn) => hasMaxTokens(fn)) || /\bmax(?:_?[Tt]okens|OutputTokens)\b|max_output_tokens|max_completion_tokens/.test(source);
    if (!hasMax && calls.some((c) => !/embed/i.test(source.slice(c.callee.start, c.callee.end)))) out.push(noMaxTokens(relPath, lineOf(first), f.lines));
  }
  return out;
}

function hasMaxTokens(fn: N): boolean {
  let found = false;
  walk(fn, (n) => {
    if (found) return false;
    if (n.type === 'ObjectProperty' && n.key && !n.computed) {
      const k = n.key.type === 'Identifier' ? n.key.name : n.key.type === 'StringLiteral' ? n.key.value : '';
      if (MAX_TOKENS_KEYS.test(k)) found = true;
    }
    return undefined;
  });
  return found;
}
