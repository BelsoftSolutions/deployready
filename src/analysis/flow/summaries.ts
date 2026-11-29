/**
 * Function summaries for the cross-file flow check (0.7.1).
 *
 * For every exported callable of a JS/TS module, record which parameters reach which kind of sink inside it. One
 * parameter at a time is treated as user input (a copy of the function scope in which the parameter is bound to
 * `req.body`) and the existing same-file sink matchers run unchanged over the body, so guards inside the helper behave
 * exactly as they do for the same-file rules. One level only: a helper that calls another imported helper is not
 * followed. SQL injection and command injection are line rules that already fire at the sink wherever the value comes
 * from, so they are out of scope here (the `exec` / `sql` kinds below are the LLM-output sinks of `llm-output-to-sink`).
 */
import { scanJsFile, loadJsFile, makeTaint, hasGuard } from '../aiapp/jsRules';
import { PARAM_MASK, paramBit, programScope } from '../aiapp/taint';
import { sinksAt } from '../aiapp/sinks';
import { lineOf as aiLineOf } from '../aiapp/ast';
import { redirectSinkAt, declaredNames, REDIRECT_PREFILTER } from '../web/redirect';
import { findWrite, hasAuth, hasDirective } from '../web/serverAction';
import { NOSQL_PREFILTER, nosqlFilterReason } from '../web/nosql';
import { SSRF_PREFILTER, ssrfSinkAt } from '../web/ssrf';
import { collectImports, isJsPath, lineOf, parseJs, scopeChain, scopeOf, type N, type Scope } from '../web/taint';
import { collectCallables, walkFrom, type Callable } from './exports';

export type FlowKind = 'url-fetch' | 'redirect' | 'nosql-filter' | 'html' | 'exec' | 'eval' | 'sql';

export interface SinkRef {
  kind: FlowKind;
  /** Line of the sink inside the helper. */
  line: number;
  /** Sink label for llm-output kinds (`eval()`, `child_process.exec()`, ...). */
  label?: string;
  /** redirect: a bypassable check exists inside the helper (finding is a warning). */
  weak?: boolean;
}

export interface FlowSummary {
  file: string;
  /** `f`, `default`, `UserDAO.getUserByUserName`. */
  exportPath: string;
  /** Line of the helper's definition. */
  line: number;
  /** Parameter index -> sinks it reaches (at most one per kind). */
  params: Map<number, SinkRef[]>;
  /** The helper writes to a database without any visible auth check, whatever its parameters are. */
  writes?: { line: number };
}

/** Files larger than this are not summarised. */
export const MAX_FILE_BYTES = 300 * 1024;
const MAX_PARAMS = 6;

const LLM_SINK_PREFILTER = /\beval\s*\(|\bFunction\s*\(|setTimeout|setInterval|innerHTML|outerHTML|dangerouslySetInnerHTML|insertAdjacentHTML|document\.write|createContextualFragment|\b(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|execa|fork|run|shell|sh)\s*\(|\.(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|queryRawUnsafe)\s*\(|\bvm\b/;
const WRITE_PREFILTER = /\b(?:insert|update|delete|upsert|create|createMany|updateMany|deleteMany|destroy|remove|insertMany|insertOne|updateOne|deleteOne|findOneAnd\w+|findByIdAnd\w+|bulkCreate|save|replaceOne|query|execute|run|exec|raw)\b|sql\s*`/;

const KIND_OF_SINK: Record<string, FlowKind | undefined> = { code: 'eval', command: 'exec', sql: 'sql', html: 'html' };

function patternNames(p: N, out: string[]): void {
  if (!p) return;
  switch (p.type) {
    case 'Identifier':
      out.push(p.name);
      break;
    case 'ObjectPattern':
      for (const prop of p.properties) patternNames(prop.type === 'RestElement' ? prop.argument : prop.value, out);
      break;
    case 'ArrayPattern':
      for (const e of p.elements) patternNames(e, out);
      break;
    case 'AssignmentPattern':
      patternNames(p.left, out);
      break;
    case 'RestElement':
      patternNames(p.argument, out);
      break;
    case 'TSParameterProperty':
      patternNames(p.parameter, out);
      break;
    default:
      break;
  }
}

/** `req.body` as a synthetic AST node: every same-file taint helper already understands it (also for objectish checks). */
function syntheticSource(): N {
  return { type: 'MemberExpression', computed: false, optional: false, object: { type: 'Identifier', name: 'req' }, property: { type: 'Identifier', name: 'body' } };
}

/** A copy of the function's scope in which the given parameter names carry user input. */
function taintedScope(base: Scope, names: string[]): Scope {
  const bindings = new Map(base.bindings);
  for (const nm of names) bindings.set(nm, [syntheticSource(), ...(base.bindings.get(nm) ?? [])]);
  return { node: base.node, bindings, params: base.params, taintedParams: base.taintedParams };
}

export function summarizeModule(relPath: string, source: string): Map<string, FlowSummary> {
  const out = new Map<string, FlowSummary>();
  if (!isJsPath(relPath) || source.length > MAX_FILE_BYTES) return out;
  try {
    return summarizeUnsafe(relPath, source, out);
  } catch {
    return new Map(); // never throw on bad input
  }
}

function summarizeUnsafe(relPath: string, source: string, out: Map<string, FlowSummary>): Map<string, FlowSummary> {
  const ast = parseJs(source);
  if (!ast) return out;
  const callables = collectCallables(ast);
  if (callables.length === 0) return out;
  const useServerFile = hasDirective(ast.program, 'use server');
  const web = { ssrf: SSRF_PREFILTER.test(source), redirect: REDIRECT_PREFILTER.test(source), nosql: NOSQL_PREFILTER.test(source) };
  const imports = collectImports(ast);
  const declared = declaredNames(ast);
  const ai = LLM_SINK_PREFILTER.test(source) ? loadJsFile(relPath, source, false) : null;
  // llm-output-to-sink already fires at a sink in this file when the file itself uses an LLM: do not report it again
  let sameFileLlmLines: Set<number> | null = null;
  const llmLines = (): Set<number> => (sameFileLlmLines ??= new Set(scanJsFile(relPath, source).filter((f) => f.rule === 'llm-output-to-sink').map((f) => f.line ?? 0)));

  for (const c of callables) {
    const summary: FlowSummary = { file: relPath, exportPath: c.exportPath, line: lineOf(c.fn), params: new Map() };
    const add = (i: number, ref: SinkRef): void => {
      const list = summary.params.get(i) ?? [];
      if (!list.some((r) => r.kind === ref.kind)) list.push(ref);
      summary.params.set(i, list);
    };
    const params: N[] = c.fn.params ?? [];
    if (web.ssrf || web.redirect || web.nosql) {
      const base = scopeOf(c.fn, c.ancestors);
      params.slice(0, MAX_PARAMS).forEach((p, i) => {
        const names: string[] = [];
        patternNames(p, names);
        if (names.length === 0) return;
        const tainted = taintedScope(base, names);
        const chainWith = (ancestors: N[], useTaint: boolean): Scope[] => scopeChain(ancestors, ast).map((s) => (useTaint && s.node === c.fn ? tainted : s));
        const kinds = new Set<FlowKind>();
        walkFrom(c.fn.body, [...c.ancestors, c.fn], (n, ancestors) => {
          if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return undefined;
          if (web.ssrf && !kinds.has('url-fetch')) {
            if (ssrfSinkAt(n, ancestors, ast, chainWith(ancestors, true), imports) && !ssrfSinkAt(n, ancestors, ast, chainWith(ancestors, false), imports)) {
              kinds.add('url-fetch');
              add(i, { kind: 'url-fetch', line: lineOf(n) });
            }
          }
          if (web.redirect && !kinds.has('redirect')) {
            const sev = redirectSinkAt(n, ancestors, ast, chainWith(ancestors, true), imports, declared);
            if (sev && !redirectSinkAt(n, ancestors, ast, chainWith(ancestors, false), imports, declared)) {
              kinds.add('redirect');
              add(i, { kind: 'redirect', line: lineOf(n), weak: sev === 'warning' });
            }
          }
          if (web.nosql && !kinds.has('nosql-filter')) {
            if (nosqlFilterReason(n, ancestors, ast, chainWith(ancestors, true)) && !nosqlFilterReason(n, ancestors, ast, chainWith(ancestors, false))) {
              kinds.add('nosql-filter');
              add(i, { kind: 'nosql-filter', line: lineOf(n) });
            }
          }
          return undefined;
        });
      });
    }
    if (ai && params.length > 0) llmSinks(ai, c, add, llmLines);
    if (!useServerFile && c.fn.body?.type === 'BlockStatement' && WRITE_PREFILTER.test(source.slice(c.fn.start, c.fn.end))) {
      const write = findWrite(c.fn);
      if (write && !hasAuth(c.fn)) summary.writes = { line: lineOf(write) };
    }
    if (summary.params.size > 0 || summary.writes) out.set(c.exportPath, summary);
  }
  return out;
}

function llmSinks(ai: NonNullable<ReturnType<typeof loadJsFile>>, c: Callable, add: (i: number, ref: SinkRef) => void, llmLines: () => Set<number>): void {
  // The aiapp analyzer works on its own parse of the file: find the same function by position.
  let fn: N | null = null;
  const covers = (n: N): boolean => !!n && typeof n.type === 'string' && n.start <= c.fn.start && n.end >= c.fn.end;
  const find = (n: N): void => {
    if (fn || !covers(n)) return;
    if (n.start === c.fn.start && n.end === c.fn.end && n.type === c.fn.type) {
      fn = n;
      return;
    }
    for (const k of Object.keys(n)) {
      if (k === 'loc' || k === 'extra' || k === 'leadingComments' || k === 'trailingComments') continue;
      const v = n[k];
      if (Array.isArray(v)) for (const x of v) find(x);
      else find(v);
    }
  };
  find(ai.program);
  const target: N | null = fn;
  if (!target) return;
  const t2 = makeTaint(ai, { seedFn: (x) => (x === target ? target.params.map((_: N, i: number) => paramBit(i)) : undefined) });
  t2.analyze(target, programScope(), (node, scope) => {
    for (const hit of sinksAt(node, scope, t2, PARAM_MASK)) {
      const kind = KIND_OF_SINK[hit.kind];
      if (!kind) continue; // ssrf / file sinks are not part of the cross-file set
      if (kind === 'sql' && scope.fn && hasGuard(scope.fn)) continue;
      const line = aiLineOf(hit.node);
      if (llmLines().has(line)) continue;
      for (let i = 0; i < 4; i++) if (hit.flags & paramBit(i)) add(i, { kind, line, label: hit.label });
    }
  });
}
