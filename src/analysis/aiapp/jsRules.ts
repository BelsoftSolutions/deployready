/** JS/TS AI-app rules: client key, system-prompt injection, output to sink, dangerous agent tools, RAG filters. */
import type { Finding } from '../../types';
import { isServerOnlyModule } from '../rules';
import type { N } from './ast';
import { dottedPath, hasDirective, isCall, isFunction, isMember, lineOf, memberProp, objProp, parseJs, propValue, rootName, stringValue, unwrap, walk } from './ast';
import { dangerousTool, keyInClient, outputToSink, ragNoFilter, systemPromptInjection } from './findings';
import { jsSdkInfo, type JsSdkInfo } from './sdk';
import { sinksAt, type SinkHit } from './sinks';
import { CLIENT, LLMRES, MODEL, PARAM_MASK, Scope, Taint, USER, paramBit, programScope } from './taint';

export interface JsFile {
  relPath: string;
  source: string;
  lines: string[];
  program: N;
  info: JsSdkInfo;
  fnByName: Map<string, N>;
}

export function loadJsFile(relPath: string, source: string, requireLlm = true): JsFile | null {
  const parsed = parseJs(relPath, source);
  if (!parsed) return null;
  const info = jsSdkInfo(parsed.ast);
  if (requireLlm && !info.usesLlm) return null;
  const fnByName = new Map<string, N>();
  walk(parsed.ast, (n) => {
    if (n.type === 'FunctionDeclaration' && n.id) fnByName.set(n.id.name, n);
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init && isFunction(unwrap(n.init))) fnByName.set(n.id.name, unwrap(n.init));
  });
  return { relPath, source, lines: source.split('\n').map((l) => l.replace(/\r$/, '')), program: parsed.ast, info, fnByName };
}

const NEXT_LIKE_RE = /(?:^|\/)(?:app|pages)\//;

export function makeTaint(f: JsFile, extra: { seedFn?: (fn: N) => number | number[] | undefined } = {}): Taint {
  return new Taint(f.info, f.source, { nextLike: NEXT_LIKE_RE.test(f.relPath), serverActions: hasDirective(f.program, 'use server'), ...extra });
}

/** Identifier names, string values, regex patterns and member names inside a node, space-joined. */
export function namesIn(node: N): string {
  const out: string[] = [];
  walk(node, (n) => {
    if (n.type === 'Identifier' || n.type === 'JSXIdentifier') out.push(n.name);
    else if (n.type === 'StringLiteral') out.push(n.value);
    else if (n.type === 'TemplateElement') out.push(n.value.cooked ?? '');
    else if (n.type === 'RegExpLiteral') out.push(`/${n.pattern}/`);
  });
  return out.join(' ');
}

const GUARD_RE = /allow|whitelist|safelist|trusted|permitted|sanitiz|confirm|approv|readonly|read_only|issafe|validat|escape|\/\^?\\?s?\*?(?:select|insert|update)/i;

/** A visible validation step inside a function: allowlist-style names, prefix/regex checks, host checks. */
export function hasGuard(fn: N): boolean {
  if (GUARD_RE.test(namesIn(fn))) return true;
  let guard = false;
  walk(fn, (n) => {
    if (guard) return false;
    if (isCall(n)) {
      const m = memberProp(unwrap(n.callee));
      if (m && /^(?:startsWith|test|includes|has|endsWith)$/.test(m)) guard = true;
    }
    if (isMember(n) && /^(?:hostname|host|origin)$/.test(memberProp(n) ?? '') ) guard = true;
    return undefined;
  });
  return guard;
}

// ---------------------------------------------------------------------------------------------------------------
// Function summaries (same-file helpers that forward a parameter to a sink)

function buildSummaries(f: JsFile, taint: Taint): void {
  for (let pass = 0; pass < 2; pass++) {
    for (const [name, fn] of f.fnByName) {
      if (!fn.params?.length) continue;
      const t2 = makeTaint(f, { seedFn: (x) => (x === fn ? fn.params.map((_: N, i: number) => paramBit(i)) : undefined) });
      for (const [k, v] of taint.summaries) t2.summaries.set(k, v);
      const params = new Map<number, { kind: string; label: string }>();
      t2.analyze(fn, programScope(), (node, scope) => {
        for (const hit of sinksAt(node, scope, t2, PARAM_MASK)) {
          if (hit.kind === 'html') continue;
          for (let i = 0; i < 4; i++) if (hit.flags & paramBit(i) && !params.has(i)) params.set(i, { kind: hit.kind, label: hit.label });
        }
      });
      if (params.size > 0) taint.summaries.set(name, { params });
    }
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Rule 1: llm-key-in-client

const CLIENT_CTOR_RE = /^(?:OpenAI|AzureOpenAI|Anthropic|AnthropicBedrock|AnthropicVertex|Groq|Mistral|MistralClient|GoogleGenerativeAI|GoogleGenAI|CohereClient|HfInference|Chat[A-Z]\w*|OpenAIEmbeddings|GoogleGenerativeAIEmbeddings)$/;
const CLIENT_FACTORY_RE = /^create(?:OpenAI|Anthropic|GoogleGenerativeAI|Google|Mistral|Groq|Cohere|Azure|OpenRouter|OpenAICompatible|XAI|DeepSeek|Perplexity|TogetherAI|Fireworks)\w*$/;
const API_KEY_PROP_RE = /api_?key|apikey|auth_?token|^token$/i;

type KeyKind = 'env' | 'literal' | 'other' | 'none';

function keyKind(node: N | null, consts: Map<string, N>, depth = 0): KeyKind {
  const n = unwrap(node);
  if (!n) return 'none';
  if (n.type === 'StringLiteral') return n.value.length > 0 ? 'literal' : 'none';
  if (n.type === 'TemplateLiteral' && n.expressions.length === 0) return 'literal';
  if (n.type === 'LogicalExpression') {
    const l = keyKind(n.left, consts, depth + 1);
    const r = keyKind(n.right, consts, depth + 1);
    return l === 'env' || r === 'env' ? 'env' : l === 'literal' || r === 'literal' ? 'literal' : 'other';
  }
  if (n.type === 'Identifier') {
    const init = consts.get(n.name);
    return init && depth < 3 ? keyKind(init, consts, depth + 1) : 'other';
  }
  const path = dottedPath(n) ?? '';
  if (/^(?:process\.env|import\.meta\.env|Deno\.env)\b/.test(path)) return 'env';
  if (isCall(n) && /^Deno\.env\.get$/.test(dottedPath(unwrap(n.callee)) ?? '')) return 'env';
  return 'other';
}

function isReactComponentFile(f: JsFile): boolean {
  if (!/\.[jt]sx$/.test(f.relPath)) return false;
  if (NEXT_LIKE_RE.test(f.relPath) || isServerOnlyModule(f.relPath, f.source)) return false;
  if (/\b(?:getServerSideProps|getStaticProps|getInitialProps)\b|export\s+(?:async\s+)?(?:function|const)\s+(?:loader|action)\b/.test(f.source)) return false;
  let jsx = false;
  walk(f.program, (n) => {
    if (n.type === 'JSXElement' || n.type === 'JSXFragment') jsx = true;
    return !jsx;
  });
  return jsx && /\bfrom\s+['"]react['"]|\buse(?:State|Effect|Ref|Callback|Memo)\s*\(/.test(f.source);
}

function clientReason(f: JsFile): string | null {
  if (hasDirective(f.program, 'use client')) return "the file has the 'use client' directive";
  if (hasDirective(f.program, 'use server') || isServerOnlyModule(f.relPath, f.source)) return null;
  if (/\bimport\.meta\.env\b/.test(f.source) && /(?:^|\/)src\//.test(f.relPath)) return 'it is Vite front-end code (import.meta.env)';
  if (isReactComponentFile(f)) return 'it is a React component file';
  return null;
}

function ruleKeyInClient(f: JsFile, node: N, consts: Map<string, N>, reason: string | null, out: Finding[]): void {
  if (node.type !== 'NewExpression' && node.type !== 'CallExpression') return;
  const callee = unwrap(node.callee);
  if (callee?.type !== 'Identifier' || !f.info.names.has(callee.name)) return;
  const isCtor = node.type === 'NewExpression' && CLIENT_CTOR_RE.test(callee.name);
  const isFactory = node.type === 'CallExpression' && CLIENT_FACTORY_RE.test(callee.name);
  if (!isCtor && !isFactory) return;
  const arg0 = unwrap(node.arguments[0]);
  let kind: KeyKind = 'none';
  let dangerous = false;
  if (arg0?.type === 'ObjectExpression') {
    for (const p of arg0.properties) {
      if (p.type !== 'ObjectProperty') continue;
      const k = p.key.type === 'Identifier' ? p.key.name : p.key.type === 'StringLiteral' ? p.key.value : '';
      if (k === 'dangerouslyAllowBrowser' && unwrap(p.value)?.type === 'BooleanLiteral' && unwrap(p.value).value === true) dangerous = true;
      if (API_KEY_PROP_RE.test(k)) kind = keyKind(p.value, consts);
    }
  } else if (arg0 && callee.name === 'GoogleGenerativeAI') {
    kind = keyKind(arg0, consts);
  }
  if (kind !== 'env' && kind !== 'literal') return;
  const what = `\`${node.type === 'NewExpression' ? 'new ' : ''}${callee.name}(...)\` with an API key`;
  if (dangerous) out.push(keyInClient(f.relPath, lineOf(node), f.lines, what, 'dangerouslyAllowBrowser is set to true'));
  else if (reason) out.push(keyInClient(f.relPath, lineOf(node), f.lines, what, reason));
}

// ---------------------------------------------------------------------------------------------------------------
// Rule 2: prompt-injection-system-prompt

const SYSTEM_KEYS = new Set(['system', 'instructions', 'systemInstruction', 'system_instruction', 'systemPrompt', 'system_prompt', 'developer']);

function isLlmApiCall(f: JsFile, node: N, scope: Scope, taint: Taint): boolean {
  const callee = unwrap(node.callee);
  const root = callee ? rootName(callee) : null;
  if (root && f.info.names.has(root)) return true;
  return (taint.taintOf(node, scope) & (LLMRES | CLIENT)) !== 0;
}

function ruleSystemPrompt(f: JsFile, node: N, scope: Scope, taint: Taint, llmArgObjs: Set<N>, parent: N | null, out: Finding[]): void {
  const user = (n: N | null | undefined): boolean => !!n && (taint.taintOf(n, scope) & USER) !== 0;
  if (node.type === 'CallExpression' || node.type === 'NewExpression') {
    if (isLlmApiCall(f, node, scope, taint)) for (const a of node.arguments) if (unwrap(a)?.type === 'ObjectExpression') llmArgObjs.add(unwrap(a));
    const callee = unwrap(node.callee);
    if (callee?.type === 'Identifier' && /^SystemMessage(?:PromptTemplate)?$/.test(callee.name) && f.info.names.has(callee.name)) {
      const a = unwrap(node.arguments[0]);
      const content = a?.type === 'ObjectExpression' ? propValue(objProp(a, 'content')) : a;
      if (user(content)) out.push(systemPromptInjection(f.relPath, lineOf(node), f.lines, `${callee.name}(...)`));
    }
    return;
  }
  if (node.type === 'ObjectProperty' && !node.computed) {
    const k = node.key.type === 'Identifier' ? node.key.name : node.key.type === 'StringLiteral' ? node.key.value : '';
    if (SYSTEM_KEYS.has(k) && user(node.value)) {
      if (parent && llmArgObjs.has(parent)) out.push(systemPromptInjection(f.relPath, lineOf(node), f.lines, `the \`${k}\` option of an LLM call`));
    }
    return;
  }
  if (node.type === 'ObjectExpression') {
    const role = stringValue(propValue(objProp(node, 'role')));
    if (role === 'system' || role === 'developer') {
      const content = propValue(objProp(node, 'content')) ?? propValue(objProp(node, 'text')) ?? propValue(objProp(node, 'parts'));
      if (user(content)) out.push(systemPromptInjection(f.relPath, lineOf(node), f.lines, `a \`role: '${role}'\` message`));
    }
    return;
  }
  if (node.type === 'ArrayExpression' && node.elements.length === 2) {
    // LangChain tuple: ["system", `...${input}`]
    if (stringValue(node.elements[0]) === 'system' && user(node.elements[1])) out.push(systemPromptInjection(f.relPath, lineOf(node), f.lines, 'a ["system", ...] prompt message'));
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Rule 3: llm-output-to-sink

function ruleOutputToSink(f: JsFile, node: N, scope: Scope, taint: Taint, out: Finding[]): void {
  for (const hit of sinksAt(node, scope, taint, MODEL)) {
    if ((hit.kind === 'ssrf' || hit.kind === 'file' || hit.kind === 'sql') && scope.fn && hasGuard(scope.fn)) continue;
    out.push(outputToSink(f.relPath, lineOf(hit.node), f.lines, hit.kind, hit.label, hit.via));
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Rule 4: agent-tool-dangerous-capability

interface ToolDef {
  name: string;
  node: N;
  handler: N;
  config: N | null;
}

function resolveHandler(f: JsFile, n: N | null): N | null {
  const u = unwrap(n);
  if (!u) return null;
  if (isFunction(u)) return u;
  if (u.type === 'Identifier') return f.fnByName.get(u.name) ?? null;
  return null;
}

function collectTools(f: JsFile): ToolDef[] {
  const tools: ToolDef[] = [];
  const mcp = [...f.info.modules.values()].some((m) => m.startsWith('@modelcontextprotocol/'));
  const toolNames = new Set<string>();
  walk(f.program, (n) => {
    if (n.type !== 'ObjectExpression') return;
    // OpenAI function tools and Anthropic tools declare names here; handler maps are matched below.
    if (stringValue(propValue(objProp(n, 'type'))) === 'function') {
      const fn = propValue(objProp(n, 'function'));
      const nm = fn ? stringValue(propValue(objProp(unwrap(fn), 'name'))) : stringValue(propValue(objProp(n, 'name')));
      if (nm) toolNames.add(nm);
    } else if (objProp(n, 'input_schema')) {
      const nm = stringValue(propValue(objProp(n, 'name')));
      if (nm) toolNames.add(nm);
    }
  });
  walk(f.program, (n) => {
    if (n.type === 'CallExpression') {
      const callee = unwrap(n.callee);
      const a0 = unwrap(n.arguments[0]);
      if (callee?.type === 'Identifier' && /^(?:tool|dynamicTool|createTool)$/.test(callee.name)) {
        if (a0?.type === 'ObjectExpression') {
          const h = resolveHandler(f, propValue(objProp(a0, 'execute')) ?? propValue(objProp(a0, 'func')) ?? propValue(objProp(a0, 'handler')));
          if (h) tools.push({ name: stringValue(propValue(objProp(a0, 'name'))) ?? stringValue(propValue(objProp(a0, 'id'))) ?? callee.name, node: n, handler: h, config: a0 });
        } else if (a0 && isFunction(a0) && f.info.names.has(callee.name)) {
          const cfg = unwrap(n.arguments[1]);
          tools.push({ name: cfg?.type === 'ObjectExpression' ? stringValue(propValue(objProp(cfg, 'name'))) ?? 'tool' : 'tool', node: n, handler: a0, config: cfg ?? null });
        }
      } else if (isMember(callee) && mcp && /^(?:tool|registerTool|addTool)$/.test(memberProp(callee) ?? '') && n.arguments.length >= 2) {
        const h = resolveHandler(f, n.arguments[n.arguments.length - 1]);
        if (h) tools.push({ name: stringValue(n.arguments[0]) ?? 'tool', node: n, handler: h, config: null });
      }
    } else if (n.type === 'NewExpression') {
      const callee = unwrap(n.callee);
      const a0 = unwrap(n.arguments[0]);
      if (callee?.type === 'Identifier' && /^Dynamic(?:Structured)?Tool$/.test(callee.name) && a0?.type === 'ObjectExpression') {
        const h = resolveHandler(f, propValue(objProp(a0, 'func')));
        if (h) tools.push({ name: stringValue(propValue(objProp(a0, 'name'))) ?? 'tool', node: n, handler: h, config: a0 });
      }
    } else if (n.type === 'ObjectExpression' && toolNames.size > 0) {
      // handler map: { run_shell: async (args) => ..., read_file }
      for (const p of n.properties) {
        const key = p.key?.type === 'Identifier' ? p.key.name : p.key?.type === 'StringLiteral' ? p.key.value : null;
        if (!key || !toolNames.has(key)) continue;
        const h = p.type === 'ObjectProperty' ? resolveHandler(f, p.value) : p.type === 'ObjectMethod' ? p : null;
        if (h) tools.push({ name: key, node: p, handler: h, config: null });
      }
    }
  });
  return tools;
}

const CAP_TEXT: Record<string, string> = {
  command: 'run shell commands',
  file: 'write or delete files',
  sql: 'run SQL it receives as an argument',
  ssrf: 'fetch any URL it is given',
  code: 'evaluate code it is given',
};

function ruleTools(f: JsFile, taint: Taint, out: Finding[]): void {
  const done = new Set<N>();
  for (const tool of collectTools(f)) {
    if (done.has(tool.handler)) continue;
    done.add(tool.handler);
    if (tool.config && /needsApproval|requireApproval|requiresApproval|requiresConfirmation|humanApproval/.test(f.source.slice(tool.config.start, tool.config.end))) continue;
    if (hasGuard(tool.handler)) continue;
    const t2 = makeTaint(f, { seedFn: (fn) => (fn === tool.handler ? MODEL : undefined) });
    for (const [k, v] of taint.summaries) t2.summaries.set(k, v);
    const caps = new Set<string>();
    t2.analyze(tool.handler, programScope(), (node, scope) => {
      for (const hit of sinksAt(node, scope, t2, MODEL)) if (hit.kind !== 'html') caps.add(hit.kind);
    });
    if (caps.size === 0) continue;
    const order = ['command', 'code', 'sql', 'file', 'ssrf'].filter((k) => caps.has(k));
    out.push(dangerousTool(f.relPath, lineOf(tool.node), f.lines, tool.name, order.map((k) => CAP_TEXT[k] ?? k)));
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Rule 6: rag-no-tenant-filter

const USER_ID_RE = /\bauth\(|\b(?:session|user\.id|userId|user_id|session\??\.user|getUser|currentUser|orgId|org_id|tenantId|tenant_id|workspaceId|teamId|accountId)\b/;
const TENANT_RE = /\b(?:user|tenant|org|organization|owner|account|workspace|team|customer|company|project)_?id\b|\bowner\b|\btenant\b|\bnamespace\b/i;
const RLS_CLIENT_RE = /createServerClient|createRouteHandlerClient|createServerComponentClient|createBrowserClient|createClientComponentClient|global\s*:\s*\{\s*headers|auth\.getUser|auth\.getSession/;
const SERVICE_ROLE_RE = /service_?role|supabaseAdmin|supabase_admin|adminClient/i;
const VECTOR_OP_RE = /<=>|<->|<#>/;

function ruleRag(f: JsFile, node: N, scope: Scope, out: Finding[]): void {
  const fn = scope.fn;
  if (!fn) return;
  const fnText = f.source.slice(fn.start, fn.end);
  if (!USER_ID_RE.test(fnText)) return;
  const report = (what: string): void => void out.push(ragNoFilter(f.relPath, lineOf(node), f.lines, what));
  if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
    const callee = unwrap(node.callee);
    const m = isMember(callee) ? memberProp(callee) : null;
    if (!m) return;
    if (/^(?:similaritySearch|similaritySearchWithScore|similaritySearchVectorWithScore)$/.test(m) && node.arguments.length < 3) report(`\`${m}()\``);
    else if (m === 'query') {
      const a = unwrap(node.arguments[0]);
      if (a?.type === 'ObjectExpression' && (objProp(a, 'vector') || objProp(a, 'queryVector') || objProp(a, 'embedding')) && !objProp(a, 'filter') && !objProp(a, 'where') && !objProp(a, 'namespace') && !/\.namespace\(/.test(f.source.slice(callee.start, callee.end))) report('A vector `query()`');
    } else if (m === 'rpc') {
      const name = stringValue(node.arguments[0]) ?? '';
      const args = unwrap(node.arguments[1]);
      if (/^match_|_match$|match_documents|similarity|vector_search|search_embeddings/i.test(name) && args?.type === 'ObjectExpression') {
        const keys = args.properties.map((p: N) => (p.key?.type === 'Identifier' ? p.key.name : p.key?.type === 'StringLiteral' ? p.key.value : ''));
        const filtered = keys.some((k: string) => /user|tenant|org|owner|account|workspace|team|filter|metadata|scope/i.test(k));
        // With the user's own session the table's RLS policies filter rows; only a service-role client bypasses them.
        if (!filtered && SERVICE_ROLE_RE.test(f.source) && !RLS_CLIENT_RE.test(f.source)) report(`The \`${name}\` RPC (service-role client, so RLS does not apply)`);
      }
    }
    return;
  }
  if (node.type === 'TemplateLiteral' || node.type === 'StringLiteral') {
    const text = node.type === 'StringLiteral' ? node.value : node.quasis.map((q: N) => q.value.cooked ?? '').join(' ');
    if (VECTOR_OP_RE.test(text) && /\border\s+by\b/i.test(text) && /\bselect\b/i.test(text) && !TENANT_RE.test(text)) report('A pgvector distance query');
  }
}

// ---------------------------------------------------------------------------------------------------------------

export function scanJsFile(relPath: string, source: string): Finding[] {
  const f = loadJsFile(relPath, source);
  if (!f) return [];
  const out: Finding[] = [];
  const taint = makeTaint(f);
  buildSummaries(f, taint);

  const consts = new Map<string, N>();
  walk(f.program, (n) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init) consts.set(n.id.name, n.init);
  });
  const reason = clientReason(f);
  const llmArgObjs = new Set<N>();
  taint.analyze(f.program, programScope(), (node, scope, parent) => {
    ruleKeyInClient(f, node, consts, reason, out);
    ruleSystemPrompt(f, node, scope, taint, llmArgObjs, parent, out);
    ruleOutputToSink(f, node, scope, taint, out);
    ruleRag(f, node, scope, out);
  });
  ruleTools(f, taint, out);
  return dedupe(out);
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

export type { SinkHit };
