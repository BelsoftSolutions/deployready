/**
 * Taint-lite for JS/TS: which expressions carry user input (USER) or model output (MODEL), tracked within a function
 * (and its closures) through const/let/destructuring/template/concatenation. No cross-file flow. Unknown calls are
 * treated as sanitisers (precision first), except a short list of pass-through helpers.
 */
import type { N } from './ast';
import { dottedPath, isCall, isFunction, isMember, memberProp, nodeText, patternNames, rootName, unwrap, childNodes } from './ast';
import type { JsSdkInfo } from './sdk';

export const USER = 1;
export const MODEL = 2;
/** Value is an LLM result object (completion, generateText result, ...). */
export const LLMRES = 4;
/** Value is an LLM client / model object. */
export const CLIENT = 8;
/** Value is the result of a paid non-text call (embeddings, images): it counts as an LLM call but its fields are not model text. */
export const PAID = 256;
const PARAM0 = 16;
/** Distinct bit per parameter (0..3), used to build function summaries. */
export const paramBit = (i: number): number => PARAM0 << Math.min(i, 3);
export const PARAM_MASK = PARAM0 | (PARAM0 << 1) | (PARAM0 << 2) | (PARAM0 << 3);
const DATA = USER | MODEL | PARAM_MASK;

const RESULT_FNS = new Set(['generateText', 'streamText', 'generateObject', 'streamObject', 'generateContent', 'embed', 'embedMany', 'generateImage', 'experimental_generateImage', 'generateSpeech', 'transcribe', 'embedContent']);
const CLIENT_CLASS_RE = /^(?:OpenAI|AzureOpenAI|Anthropic|AnthropicBedrock|AnthropicVertex|Groq|Mistral|MistralClient|Ollama|GoogleGenerativeAI|GoogleGenAI|Cohere|CohereClient|HfInference|Chat[A-Z]\w*|OpenAIEmbeddings|Agent|ToolLoopAgent)$/;
const STR_METHODS = new Set(['trim', 'trimStart', 'trimEnd', 'slice', 'substring', 'substr', 'replace', 'replaceAll', 'toLowerCase', 'toUpperCase', 'split', 'join', 'concat', 'toString', 'at', 'padStart', 'padEnd', 'get', 'getAll', 'map', 'filter', 'flat', 'flatMap', 'find', 'normalize', 'repeat', 'values', 'entries', 'keys']);
const REQ_METHODS = new Set(['json', 'text', 'formData', 'blob', 'arrayBuffer', 'param', 'query', 'header', 'cookie', 'get', 'valid']);
const REQ_PROPS = new Set(['query', 'params', 'body', 'headers', 'cookies', 'files', 'file']);
const LAMBDA_PROPS = new Set(['body', 'queryStringParameters', 'pathParameters', 'headers', 'multiValueQueryStringParameters']);
const HTTP_VERBS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']);
const REQ_CONTAINERS = new Set(['c', 'ctx', 'context', 'event']);

export class Scope {
  readonly vars = new Map<string, number>();
  readonly reqNames = new Set<string>();
  constructor(readonly parent: Scope | null, readonly fn: N | null) {}
  lookup(name: string): number | undefined {
    for (let s: Scope | null = this; s; s = s.parent) {
      const v = s.vars.get(name);
      if (v !== undefined) return v;
    }
    return undefined;
  }
  isReqName(name: string): boolean {
    for (let s: Scope | null = this; s; s = s.parent) if (s.reqNames.has(name)) return true;
    return false;
  }
}

export interface Summary {
  /** Parameter index -> first sink kind it reaches. */
  params: Map<number, { kind: string; label: string }>;
}

export interface TaintOptions {
  /** Path looks like a Next.js app/pages tree: params/searchParams props are user input. */
  nextLike?: boolean;
  /** File (or function) is a server action module: every parameter is user input. */
  serverActions?: boolean;
  /** Extra flags for every parameter of a function (rule 4 tool handlers, summaries). */
  seedFn?: (fn: N) => number | number[] | undefined;
}

export type NodeHook = (node: N, scope: Scope, parent: N | null) => void;

export class Taint {
  readonly summaries = new Map<string, Summary>();
  constructor(readonly info: JsSdkInfo, readonly src: string, readonly opts: TaintOptions = {}) {}

  isReqRoot(n: N, scope: Scope): boolean {
    const u = unwrap(n);
    if (!u) return false;
    if (u.type === 'Identifier') return u.name === 'req' || u.name === 'request' || scope.isReqName(u.name);
    if (isMember(u)) {
      const p = memberProp(u);
      const o = unwrap(u.object);
      return !!p && (p === 'req' || p === 'request') && o?.type === 'Identifier' && REQ_CONTAINERS.has(o.name);
    }
    return false;
  }

  private userMember(e: N, scope: Scope): boolean {
    const p = memberProp(e);
    const o = unwrap(e.object);
    if (p && REQ_PROPS.has(p) && this.isReqRoot(o, scope)) return true;
    if (p && LAMBDA_PROPS.has(p) && o?.type === 'Identifier' && (o.name === 'event' || o.name === 'lambdaEvent')) return true;
    return false;
  }

  private modelMember(e: N): boolean {
    const p = memberProp(e);
    if (!p) return false;
    const text = nodeText(this.src, e);
    if (/^(?:content|text|arguments|function_call|tool_calls|output_text|refusal)$/.test(p) && /\bchoices\b/.test(text)) return true;
    // Tool-call payloads chosen by the model: toolCall.function.arguments, block.input, toolCall.args
    if (p === 'arguments' && /\bfunction\b|tool_?calls?/i.test(text)) return true;
    if ((p === 'input' || p === 'args') && /^(?:tool|block|call|use|part|toolCall|toolUse)\w*\b/i.test(rootName(e) ?? '')) return true;
    return false;
  }

  /** Flags of an expression evaluated in `scope`. */
  taintOf(node: N, scope: Scope): number {
    const e = unwrap(node);
    if (!e) return 0;
    switch (e.type) {
      case 'Identifier': {
        const v = scope.lookup(e.name);
        if (v !== undefined) return v;
        if (e.name === 'searchParams' && this.opts.nextLike) return USER;
        return this.info.localClients.has(e.name) ? CLIENT : 0;
      }
      case 'TemplateLiteral':
        return e.expressions.reduce((a: number, x: N) => a | (this.taintOf(x, scope) & DATA), 0);
      case 'BinaryExpression':
        return e.operator === '+' ? (this.taintOf(e.left, scope) | this.taintOf(e.right, scope)) & DATA : 0;
      case 'LogicalExpression':
        return (this.taintOf(e.left, scope) | this.taintOf(e.right, scope)) & DATA;
      case 'ConditionalExpression':
        if (this.hasAllowlistTest(e.test)) return 0;
        return (this.taintOf(e.consequent, scope) | this.taintOf(e.alternate, scope)) & DATA;
      case 'ArrayExpression':
        return e.elements.reduce((a: number, x: N) => a | (x ? this.taintOf(x, scope) & DATA : 0), 0);
      case 'ObjectExpression':
        return e.properties.reduce((a: number, p: N) => a | (p.type === 'ObjectProperty' ? this.taintOf(p.value, scope) & DATA : p.type === 'SpreadElement' ? this.taintOf(p.argument, scope) & DATA : 0), 0);
      case 'SpreadElement':
        return this.taintOf(e.argument, scope) & DATA;
      case 'AssignmentExpression':
        return this.taintOf(e.right, scope);
      case 'SequenceExpression':
        return this.taintOf(e.expressions[e.expressions.length - 1], scope);
      case 'MemberExpression':
      case 'OptionalMemberExpression': {
        if (this.userMember(e, scope)) return USER;
        if (this.modelMember(e)) return MODEL;
        if (memberProp(e) === 'searchParams') return USER;
        const obj = this.taintOf(e.object, scope);
        if (obj & CLIENT) return CLIENT;
        if (obj & LLMRES) return MODEL | LLMRES | (obj & DATA);
        return obj & DATA;
      }
      case 'NewExpression': {
        const c = unwrap(e.callee);
        if (c?.type === 'Identifier' && this.info.names.has(c.name) && CLIENT_CLASS_RE.test(c.name)) return CLIENT;
        if (c?.type === 'Identifier' && this.info.names.has(c.name) && /^(?:Chat|Agent)/.test(c.name)) return CLIENT;
        return 0;
      }
      case 'CallExpression':
      case 'OptionalCallExpression':
        return this.callFlags(e, scope);
      default:
        return 0;
    }
  }

  private hasAllowlistTest(test: N): boolean {
    let found = false;
    const visit = (n: N): void => {
      if (found || !n) return;
      if (isCall(n)) {
        const p = memberProp(unwrap(n.callee));
        if (p && /^(?:includes|has|test|indexOf|some|every|startsWith|endsWith)$/.test(p)) found = true;
      }
      if (n.type === 'BinaryExpression' && n.operator === 'in') found = true;
      for (const c of childNodes(n)) visit(c);
    };
    visit(test);
    return found;
  }

  private callFlags(e: N, scope: Scope): number {
    const callee = unwrap(e.callee);
    if (!callee) return 0;
    if (callee.type === 'Identifier') {
      const name = callee.name;
      if (this.info.names.has(name)) {
        if (/^embed|^generateImage|^experimental_generateImage/.test(name)) return PAID;
        if (RESULT_FNS.has(name)) return LLMRES;
        if (/^create[A-Z]/.test(name) || CLIENT_CLASS_RE.test(name)) return CLIENT;
      }
      if (name === 'String' || name === 'decodeURIComponent' || name === 'unescape') return e.arguments[0] ? this.taintOf(e.arguments[0], scope) & DATA : 0;
      if (this.info.localClients.has(name)) return LLMRES;
      return 0;
    }
    if (!isMember(callee)) return 0;
    const method = memberProp(callee);
    const obj = unwrap(callee.object);
    const root = rootName(callee);
    if (obj?.type === 'Identifier') {
      // import * as ai from 'ai'; ai.generateText(...)
      if (obj.name === 'JSON' && (method === 'parse' || method === 'stringify')) return e.arguments[0] ? this.taintOf(e.arguments[0], scope) & DATA : 0;
      if ((obj.name === 'path' || obj.name === 'posix' || obj.name === 'pathLib') && method && /^(?:join|resolve|normalize|format)$/.test(method)) {
        return e.arguments.reduce((a: number, x: N) => a | (this.taintOf(x, scope) & DATA), 0);
      }
      if (this.info.names.has(obj.name) && method && RESULT_FNS.has(method)) return /^embed|^generateImage/.test(method) ? PAID : LLMRES;
    }
    // request accessors: req.json(), c.req.query('x'), searchParams.get('q'), formData.get('f')
    if (method && REQ_METHODS.has(method) && this.isReqRoot(obj, scope)) return USER;
    const objFlags = this.taintOf(obj, scope);
    if (objFlags & CLIENT) {
      if (/\bembeddings?\b|\bimages?\b/.test(nodeText(this.src, callee)) || (method && /^embed/i.test(method))) return PAID;
      if (method && /^(?:getGenerativeModel|bind|bindTools|withStructuredOutput|withConfig|withRetry|pipe|chat|model|languageModel)$/.test(method)) return CLIENT;
      return LLMRES;
    }
    if (objFlags & LLMRES) return method && /^(?:text|json|content|getText|output)$/.test(method) ? MODEL : 0;
    if (method === 'pipe' && e.arguments.some((a: N) => this.taintOf(a, scope) & CLIENT)) return CLIENT;
    if (root && this.info.localClients.has(root) && !scope.lookup(root)) return LLMRES;
    if (objFlags & DATA && method && STR_METHODS.has(method)) return objFlags & DATA;
    return 0;
  }

  declare(pattern: N, flags: number, scope: Scope): void {
    if (!pattern) return;
    if (pattern.type === 'Identifier') {
      scope.vars.set(pattern.name, flags);
      return;
    }
    const derived = flags & LLMRES ? MODEL | (flags & DATA) : flags & DATA;
    for (const name of patternNames(pattern)) scope.vars.set(name, derived);
  }

  /** Walk `node` in source order with scopes; `hook` runs pre-order on every node. */
  analyze(node: N, scope: Scope, hook: NodeHook, parent: N | null = null): void {
    hook(node, scope, parent);
    switch (node.type) {
      case 'FunctionDeclaration':
      case 'FunctionExpression':
      case 'ArrowFunctionExpression':
      case 'ObjectMethod':
      case 'ClassMethod': {
        const fnScope = new Scope(scope, node);
        this.seedParams(node, parent, fnScope);
        for (const p of node.params) this.analyzeDefaults(p, fnScope, hook);
        if (node.body) this.analyze(node.body, fnScope, hook, node);
        return;
      }
      case 'VariableDeclarator': {
        if (node.init) this.analyze(node.init, scope, hook, node);
        this.declare(node.id, node.init ? this.taintOf(node.init, scope) : 0, scope);
        return;
      }
      case 'AssignmentExpression': {
        this.analyze(node.right, scope, hook, node);
        const left = unwrap(node.left);
        if (left?.type === 'Identifier') {
          const rhs = this.taintOf(node.right, scope);
          const prev = scope.lookup(left.name) ?? 0;
          const next = node.operator === '=' ? rhs : (prev | rhs) & DATA;
          // Assign into the scope that owns the variable, else the current one.
          let owner: Scope = scope;
          for (let s: Scope | null = scope; s; s = s.parent) if (s.vars.has(left.name)) { owner = s; break; }
          owner.vars.set(left.name, node.operator === '=' ? next : next | (prev & ~DATA));
        } else if (left) {
          this.analyze(left, scope, hook, node);
        }
        return;
      }
      case 'ForOfStatement':
      case 'ForInStatement': {
        this.analyze(node.right, scope, hook, node);
        const f = this.taintOf(node.right, scope);
        const elem = f & LLMRES ? MODEL : f & DATA;
        const left = node.left.type === 'VariableDeclaration' ? node.left.declarations[0]?.id : node.left;
        this.declare(left, node.type === 'ForOfStatement' ? elem : 0, scope);
        this.analyze(node.body, scope, hook, node);
        return;
      }
      case 'CatchClause': {
        const cs = new Scope(scope, scope.fn);
        if (node.param) this.declare(node.param, 0, cs);
        this.analyze(node.body, cs, hook, node);
        return;
      }
      default:
        for (const c of childNodes(node)) this.analyze(c, scope, hook, node);
    }
  }

  private analyzeDefaults(p: N, scope: Scope, hook: NodeHook): void {
    if (p.type === 'AssignmentPattern' && p.right) this.analyze(p.right, scope, hook, p);
  }

  private seedParams(fn: N, parent: N | null, scope: Scope): void {
    const params: N[] = fn.params ?? [];
    for (const p of params) {
      const ann = p.typeAnnotation ? this.src.slice(p.typeAnnotation.start, p.typeAnnotation.end) : '';
      if (p.type === 'Identifier' && /\b(?:Next)?Request\b|\bIncomingMessage\b/.test(ann)) scope.reqNames.add(p.name);
      if (p.type === 'AssignmentPattern' && p.left.type === 'Identifier' && /\bRequest\b/.test(p.left.typeAnnotation ? nodeText(this.src, p.left.typeAnnotation) : '')) scope.reqNames.add(p.left.name);
      for (const name of patternNames(p)) scope.vars.set(name, 0);
    }
    let name: string | null = fn.id?.name ?? null;
    if (!name && parent?.type === 'VariableDeclarator' && parent.id.type === 'Identifier') name = parent.id.name;
    const seeded = this.opts.seedFn?.(fn);
    if (seeded !== undefined) {
      params.forEach((p, i) => {
        const f = Array.isArray(seeded) ? seeded[i] ?? 0 : seeded;
        for (const n of patternNames(p)) scope.vars.set(n, f);
      });
      return;
    }
    // onFinish({ text }) style callbacks receive the model result.
    if (parent?.type === 'ObjectProperty' || parent?.type === 'ObjectMethod') {
      const k = parent.key;
      const kn = k?.type === 'Identifier' ? k.name : k?.type === 'StringLiteral' ? k.value : '';
      if (/^(?:onFinish|onStepFinish|onCompletion|onChunk)$/.test(kn)) {
        for (const p of params) for (const n of patternNames(p)) scope.vars.set(n, MODEL);
        return;
      }
    }
    if (this.opts.serverActions) {
      for (const p of params) for (const n of patternNames(p)) scope.vars.set(n, USER);
      return;
    }
    if (name && HTTP_VERBS.has(name) && params[1]) {
      for (const n of patternNames(params[1])) scope.vars.set(n, USER);
    }
    if (this.opts.nextLike) {
      for (const p of params) for (const n of patternNames(p)) if (n === 'searchParams' || n === 'params') scope.vars.set(n, USER);
    }
  }
}

export function programScope(): Scope {
  return new Scope(null, null);
}

export { dottedPath, isFunction };
