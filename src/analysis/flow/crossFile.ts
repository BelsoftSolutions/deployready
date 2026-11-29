/**
 * Cross-file data flow, one level deep (0.7.1). A route / action passes user input (or model output) to a function
 * imported from another project module; the callee's summary (see summaries.ts) says that parameter reaches a sink, so
 * the finding is reported at the call site with the helper's sink as a related location.
 *
 * Rules produced: ssrf, open-redirect, nosql-injection, llm-output-to-sink, server-action-no-auth. SQL injection and
 * command injection are line rules that already fire at the sink regardless of where the value comes from, so they
 * are out of scope here. Two levels (helper -> helper) are deliberately not followed.
 */
import * as crypto from 'crypto';
import type { Finding } from '../../types';
import { outputToSink } from '../aiapp/findings';
import { hasGuard, loadJsFile, makeTaint } from '../aiapp/jsRules';
import { MODEL, programScope } from '../aiapp/taint';
import { lineOf as aiLineOf } from '../aiapp/ast';
import { buildRedirect } from '../web/redirect';
import { PUBLIC_NAME, findWrite, forEachServerAction, hasAuth, isPublicActionPath, serverActionFinding } from '../web/serverAction';
import { nosqlOperatorFinding, typeChecked } from '../web/nosql';
import { ssrfFinding } from '../web/ssrf';
import { chainOf, collectImports, guardStrength, isJsPath, isTainted, lineOf, parseJs, scopeChain, snippet, unwrap, urlTaint, walk, type N } from '../web/taint';
import { createResolver, parseResolverConfig, type Resolver } from './resolve';
import { MAX_FILE_BYTES, summarizeModule, type FlowKind, type FlowSummary, type SinkRef } from './summaries';

export const MAX_MODULES = 2000;

export interface FlowOptions {
  /** Contents of the project's root tsconfig.json / jsconfig.json (paths / baseUrl), when known. */
  tsconfig?: string;
  /** MongoDB project context (same meaning as for the same-file nosql-injection rule). */
  mongo: boolean;
  sanitized: boolean;
}

const sha = (s: string): string => crypto.createHash('sha1').update(s).digest('hex');
/** Summaries cached across scans by relPath + source hash (bounded). */
const SUMMARY_CACHE = new Map<string, Map<string, FlowSummary>>();
const SUMMARY_CACHE_MAX = 4000;

const SOURCE_HINT = /\b(?:req|request|_req)\b|\bctx\b|\bc\.req\b|searchParams|formData|use server|\bevent\b|\bparams\b|\bbody\b|\bquery\b|choices|generateText|streamText|completion|messages\.create|\bresponse\b|\bresult\b/;
const IMPORT_SPEC = /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|\bimport\s+)(['"])([^'"\n]+)\1/g;

const VERB: Record<FlowKind, string> = {
  'url-fetch': 'fetches it as a URL',
  redirect: 'redirects to it',
  'nosql-filter': 'uses it in a MongoDB filter',
  html: 'inserts it as HTML',
  exec: 'runs it as a shell command',
  eval: 'evaluates it as code',
  sql: 'uses it in a SQL query',
};
const AI_KIND: Partial<Record<FlowKind, string>> = { html: 'html', exec: 'command', eval: 'code', sql: 'sql' };

interface FileCtx {
  imports: Map<string, { file: string; imported: string }>;
  instances: Map<string, { file: string; cls: string }>;
}

function buildFileCtx(ast: N, relPath: string, resolver: Resolver): FileCtx {
  const imports = new Map<string, { file: string; imported: string }>();
  for (const [local, info] of collectImports(ast)) {
    const file = resolver.resolve(relPath, info.module);
    if (file) imports.set(local, { file, imported: info.imported });
  }
  const instances = new Map<string, { file: string; cls: string }>();
  if (imports.size === 0) return { imports, instances };
  const bind = (name: string, init: N): void => {
    const x = unwrap(init);
    if (!x || (x.type !== 'NewExpression' && x.type !== 'CallExpression')) return;
    const callee = unwrap(x.callee);
    if (callee.type === 'Identifier') {
      const imp = imports.get(callee.name);
      if (imp) instances.set(name, { file: imp.file, cls: imp.imported });
      return;
    }
    const ch = chainOf(callee);
    if (ch && ch.length === 2) {
      const imp = imports.get(ch[0]!);
      if (imp && imp.imported === 'default') instances.set(name, { file: imp.file, cls: ch[1]! });
    }
  };
  walk(ast.program ?? ast, (n) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init) bind(n.id.name, n.init);
    else if (n.type === 'AssignmentExpression' && n.operator === '=' && n.left.type === 'Identifier') bind(n.left.name, n.right);
  });
  return { imports, instances };
}

/** Where does this call go? Candidate export paths in the imported module. */
function calleeTarget(call: N, ctx: FileCtx): { file: string; paths: string[] } | null {
  const callee = unwrap(call.callee);
  if (!callee) return null;
  if (callee.type === 'Identifier') {
    const imp = ctx.imports.get(callee.name);
    return imp ? { file: imp.file, paths: [imp.imported] } : null;
  }
  const ch = chainOf(callee);
  if (!ch || ch.length !== 2) return null;
  const [root, m] = ch as [string, string];
  const imp = ctx.imports.get(root);
  if (imp) return { file: imp.file, paths: imp.imported === 'default' ? [m, `default.${m}`] : [`${imp.imported}.${m}`] };
  const inst = ctx.instances.get(root);
  if (inst) return { file: inst.file, paths: [`${inst.cls}.${m}`] };
  return null;
}

export function crossFileFindings(sources: ReadonlyMap<string, string>, opts: FlowOptions): Finding[] {
  const resolver = createResolver(sources, parseResolverConfig(opts.tsconfig));
  const jsFiles = [...sources.keys()].filter((p) => isJsPath(p) && !/\.d\.ts$/.test(p));

  // Cheap pass: who imports whom (regex only), so only callers of project modules are parsed.
  const callers: string[] = [];
  for (const rel of jsFiles) {
    const src = sources.get(rel)!;
    if (src.length > MAX_FILE_BYTES || !SOURCE_HINT.test(src)) continue;
    let local = false;
    for (const m of src.matchAll(IMPORT_SPEC)) {
      if (resolver.resolve(rel, m[2]!)) {
        local = true;
        break;
      }
    }
    if (local) callers.push(rel);
  }

  let modules = 0;
  const summariesOf = (file: string): Map<string, FlowSummary> => {
    const src = sources.get(file);
    if (src === undefined) return new Map();
    const key = `${file}\0${sha(src)}`;
    const hit = SUMMARY_CACHE.get(key);
    if (hit) return hit;
    if (modules >= MAX_MODULES) return new Map();
    modules++;
    const s = summarizeModule(file, src);
    if (SUMMARY_CACHE.size >= SUMMARY_CACHE_MAX) SUMMARY_CACHE.delete(SUMMARY_CACHE.keys().next().value as string);
    SUMMARY_CACHE.set(key, s);
    return s;
  };
  const lookup = (ctx: FileCtx, call: N): FlowSummary | null => {
    const t = calleeTarget(call, ctx);
    if (!t) return null;
    const table = summariesOf(t.file);
    for (const p of t.paths) {
      const s = table.get(p);
      if (s) return s;
    }
    return null;
  };

  const out: Finding[] = [];
  const seen = new Set<string>();
  const emit = (f: Finding): void => {
    const k = `${f.rule}:${f.file}:${f.line}`;
    if (seen.has(k)) return;
    seen.add(k);
    out.push(f);
  };

  for (const rel of callers) {
    try {
      callerFindings(rel, sources.get(rel)!, resolver, lookup, opts, emit);
    } catch {
      // one unparsable or odd file must not stop the rest
    }
  }
  return out;
}

function annotate(f: Finding, s: FlowSummary, sink: SinkRef): Finding {
  const where = `${s.file}:${sink.line}`;
  return {
    ...f,
    description: `${f.description} The value is passed to \`${s.exportPath}\` in \`${where}\`, which ${VERB[sink.kind]}.`,
    crossFile: true,
    related: [{ file: s.file, line: sink.line, note: `${sink.kind} sink in ${s.exportPath}` }],
  };
}

type Lookup = (ctx: FileCtx, call: N) => FlowSummary | null;

function callerFindings(rel: string, source: string, resolver: Resolver, lookup: Lookup, opts: FlowOptions, emit: (f: Finding) => void): void {
  const ast = parseJs(source);
  if (!ast) return;
  const ctx = buildFileCtx(ast, rel, resolver);
  if (ctx.imports.size === 0) return;

  walk(ast.program, (n, ancestors) => {
    if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return;
    const summary = lookup(ctx, n);
    if (!summary || summary.params.size === 0) return;
    let chain: ReturnType<typeof scopeChain> | null = null;
    const getChain = (): ReturnType<typeof scopeChain> => (chain ??= scopeChain(ancestors, ast));
    const args: N[] = n.arguments;
    for (let i = 0; i < args.length; i++) {
      const arg = args[i];
      if (arg.type === 'SpreadElement') break;
      for (const sink of summary.params.get(i) ?? []) {
        const line = lineOf(n);
        const ev = snippet(source, n);
        if (sink.kind === 'url-fetch') {
          if (urlTaint(arg, getChain()) !== 'origin') continue;
          if (guardStrength(n, [arg], ancestors, ast, { mode: 'request' }) === 'strong') continue;
          emit(annotate(ssrfFinding(rel, line, ev), summary, sink));
        } else if (sink.kind === 'redirect') {
          if (urlTaint(arg, getChain()) !== 'origin') continue;
          const guard = guardStrength(n, [arg], ancestors, ast, { mode: 'redirect' });
          if (guard === 'strong') continue;
          const weak = guard === 'weak' || !!sink.weak;
          emit(annotate(buildRedirect(rel, line, ev, weak ? 'warning' : 'critical', weak), summary, sink));
        } else if (sink.kind === 'nosql-filter') {
          if (!opts.mongo || opts.sanitized) continue;
          if (!isTainted(arg, getChain(), { objectish: true }) || typeChecked(arg, ancestors, getChain())) continue;
          emit(annotate(nosqlOperatorFinding(rel, line, 'a request value is passed on to a database filter without a type check', ev), summary, sink));
        }
      }
    }
  });

  llmCallers(rel, source, ctx, lookup, emit);
  serverActionCallers(rel, source, ast, ctx, lookup, emit);
}

function llmCallers(rel: string, source: string, ctx: FileCtx, lookup: Lookup, emit: (f: Finding) => void): void {
  if (!/\b(?:openai|anthropic|ai|langchain|generative|mistral|groq|ollama|cohere|genai|llm)\b/i.test(source)) return;
  const f = loadJsFile(rel, source);
  if (!f) return;
  const taint = makeTaint(f);
  taint.analyze(f.program, programScope(), (node, scope) => {
    if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return;
    const summary = lookup(ctx, node);
    if (!summary) return;
    node.arguments.forEach((arg: N, i: number) => {
      if (arg.type === 'SpreadElement') return;
      for (const sink of summary.params.get(i) ?? []) {
        const aiKind = AI_KIND[sink.kind];
        if (!aiKind) continue;
        if (!(taint.taintOf(arg, scope) & MODEL)) continue;
        if (aiKind === 'sql' && scope.fn && hasGuard(scope.fn)) continue;
        emit(annotate(outputToSink(rel, aiLineOf(node), f.lines, aiKind, sink.label ?? sink.kind, summary.exportPath), summary, sink));
      }
    });
  });
}

function serverActionCallers(rel: string, source: string, ast: N, ctx: FileCtx, lookup: Lookup, emit: (f: Finding) => void): void {
  if (!/['"]use server['"]/.test(source) || isPublicActionPath(rel)) return;
  forEachServerAction(ast, (fn, name) => {
    if (fn.body?.type !== 'BlockStatement') return;
    if (name && PUBLIC_NAME.test(name)) return;
    // the same-file rule already covers an action that writes itself; an action that checks the caller is fine
    if (findWrite(fn) || hasAuth(fn)) return;
    let done = false;
    walk(fn.body, (n) => {
      if (done || (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression')) return done ? false : undefined;
      const summary = lookup(ctx, n);
      if (!summary?.writes) return undefined;
      done = true;
      const sink: SinkRef = { kind: 'sql', line: summary.writes.line };
      const base = serverActionFinding(rel, lineOf(n), name, snippet(source, n));
      emit({
        ...base,
        description: `${base.description} The write happens in \`${summary.exportPath}\` in \`${summary.file}:${sink.line}\`, which this action calls without checking who the caller is.`,
        crossFile: true,
        related: [{ file: summary.file, line: sink.line, note: `db-write in ${summary.exportPath}` }],
      });
      return false;
    });
  });
}
