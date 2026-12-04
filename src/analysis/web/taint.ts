/**
 * Taint-lite for JS/TS (0.7). Small, dependency-free helpers shared by the web checks (and reusable by other
 * areas): parse a file once, walk it with its ancestors, follow `const x = <source>` / destructuring / template /
 * concatenation inside the same file, and ask "is this expression user-controlled, and does the user control the
 * whole value / the origin, or only a path part after a constant origin?".
 *
 * Deliberately conservative: no cross-file flow, unknown function calls do not propagate taint, casts
 * (`Number(x)`, `parseInt(x)`) clear it. Never throws on bad input (parse failure returns null).
 */
import { parseSourceCached } from '../../utils/astCache';

// Babel nodes are walked structurally; typing every shape would triple the code for no safety gain here.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export type N = any;

const JS_EXT = /\.(?:[cm]?[jt]sx?)$/i;
export function isJsPath(relPath: string): boolean {
  return JS_EXT.test(relPath);
}

// ---------------------------------------------------------------------------------------------------------
// Parsing and walking
// ---------------------------------------------------------------------------------------------------------

const cache = new Map<string, { source: string; ast: N | null }>();
const CACHE_MAX = 16;

/** Parse JS/TS/JSX once per path+source (small cache). Null on a hard parse failure. */
export function parseCached(relPath: string, source: string): N | null {
  const hit = cache.get(relPath);
  if (hit && hit.source === source) return hit.ast;
  const ast = parseJs(source);
  if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value as string);
  cache.set(relPath, { source, ast });
  return ast;
}

export function parseJs(source: string): N | null {
  return parseSourceCached(source);
}

const SKIP_KEYS = new Set(['loc', 'start', 'end', 'leadingComments', 'trailingComments', 'innerComments', 'extra', 'errors', 'tokens', 'comments', 'typeAnnotation', 'returnType', 'typeParameters', 'typeArguments']);

export function childNodes(node: N): N[] {
  const out: N[] = [];
  for (const key of Object.keys(node)) {
    if (SKIP_KEYS.has(key)) continue;
    const v = node[key];
    if (Array.isArray(v)) {
      for (const c of v) if (c && typeof c.type === 'string') out.push(c);
    } else if (v && typeof v.type === 'string') out.push(v);
  }
  return out;
}

/** Depth-first walk. `visit` gets the node and its ancestors (root first); return false to skip the subtree. */
export function walk(root: N, visit: (node: N, ancestors: N[]) => boolean | void): void {
  const ancestors: N[] = [];
  const go = (node: N): void => {
    if (visit(node, ancestors) === false) return;
    ancestors.push(node);
    for (const c of childNodes(node)) go(c);
    ancestors.pop();
  };
  go(root);
}

export function isFunctionNode(n: N): boolean {
  return (
    !!n &&
    (n.type === 'FunctionDeclaration' ||
      n.type === 'FunctionExpression' ||
      n.type === 'ArrowFunctionExpression' ||
      n.type === 'ObjectMethod' ||
      n.type === 'ClassMethod' ||
      n.type === 'ClassPrivateMethod')
  );
}

/** Walk a function (or any node) body without descending into nested functions. */
export function walkShallow(root: N, visit: (node: N, ancestors: N[]) => void): void {
  walk(root, (n, anc) => {
    if (n !== root && isFunctionNode(n)) return false;
    visit(n, anc);
    return undefined;
  });
}

export function unwrap(n: N): N {
  let x = n;
  while (x && (x.type === 'TSAsExpression' || x.type === 'TSNonNullExpression' || x.type === 'ParenthesizedExpression' || x.type === 'TSTypeAssertion' || x.type === 'TSSatisfiesExpression' || x.type === 'AwaitExpression')) {
    x = x.expression ?? x.argument;
  }
  return x;
}

/** `a.b.c` / `a?.b` / `a['b']` (string key) as ['a','b','c'], or null when the chain has calls or computed keys. */
export function chainOf(n: N): string[] | null {
  const x = unwrap(n);
  if (!x) return null;
  if (x.type === 'Identifier') return [x.name];
  if (x.type === 'ThisExpression') return ['this'];
  if (x.type === 'MemberExpression' || x.type === 'OptionalMemberExpression') {
    const base = chainOf(x.object);
    if (!base) return null;
    if (!x.computed && x.property.type === 'Identifier') return [...base, x.property.name];
    if (x.computed && (x.property.type === 'StringLiteral' || (x.property.type === 'TemplateLiteral' && x.property.expressions.length === 0))) {
      return [...base, x.property.type === 'StringLiteral' ? x.property.value : x.property.quasis[0].value.cooked];
    }
    return null;
  }
  return null;
}

/** Name of a callee: `fetch` for `fetch(...)`, `get` for `a.b.get(...)`. */
export function calleeName(call: N): string | null {
  const c = unwrap(call.callee);
  if (!c) return null;
  if (c.type === 'Identifier') return c.name;
  if ((c.type === 'MemberExpression' || c.type === 'OptionalMemberExpression') && !c.computed && c.property.type === 'Identifier') return c.property.name;
  return null;
}

/** First identifier of a member-call chain, looking through calls: `supabase.from('x').insert()` -> supabase. */
export function rootIdentifier(n: N): string | null {
  let x = unwrap(n);
  for (let i = 0; i < 50 && x; i++) {
    if (x.type === 'Identifier') return x.name;
    if (x.type === 'MemberExpression' || x.type === 'OptionalMemberExpression') x = unwrap(x.object);
    else if (x.type === 'CallExpression' || x.type === 'OptionalCallExpression') x = unwrap(x.callee);
    else if (x.type === 'NewExpression') x = unwrap(x.callee);
    else return null;
  }
  return null;
}

export function lineOf(node: N): number {
  return node.loc?.start.line ?? 1;
}

export function stringValue(n: N): string | null {
  const x = unwrap(n);
  if (!x) return null;
  if (x.type === 'StringLiteral') return x.value;
  if (x.type === 'TemplateLiteral' && x.expressions.length === 0) return x.quasis[0].value.cooked ?? '';
  return null;
}

export function snippet(source: string, node: N, max = 120): string {
  const s = source.slice(node.start, node.end).replace(/\s+/g, ' ').trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

// ---------------------------------------------------------------------------------------------------------
// Imports
// ---------------------------------------------------------------------------------------------------------

export interface ImportInfo {
  module: string;
  /** Imported name ('default' for default / namespace / require result). */
  imported: string;
}

/** Local name -> where it came from (ES imports and `const x = require('m')` / `const { a: b } = require('m')`). */
export function collectImports(ast: N): Map<string, ImportInfo> {
  const out = new Map<string, ImportInfo>();
  const program = ast.program ?? ast;
  walk(program, (n) => {
    if (n.type === 'ImportDeclaration') {
      for (const s of n.specifiers) {
        if (s.type === 'ImportSpecifier') out.set(s.local.name, { module: n.source.value, imported: s.imported.name ?? s.imported.value });
        else out.set(s.local.name, { module: n.source.value, imported: 'default' });
      }
    } else if (n.type === 'VariableDeclarator' && n.init) {
      let init = unwrap(n.init);
      // require('m').x
      let prop: string | null = null;
      if (init.type === 'MemberExpression' && !init.computed && init.property.type === 'Identifier') {
        prop = init.property.name;
        init = unwrap(init.object);
      }
      if (init.type === 'CallExpression' && init.callee.type === 'Identifier' && init.callee.name === 'require' && init.arguments.length === 1) {
        const mod = stringValue(init.arguments[0]);
        if (mod === null) return;
        if (n.id.type === 'Identifier') out.set(n.id.name, { module: mod, imported: prop ?? 'default' });
        else if (n.id.type === 'ObjectPattern') {
          for (const p of n.id.properties) {
            if (p.type === 'ObjectProperty' && p.value.type === 'Identifier') {
              const key = p.key.type === 'Identifier' ? p.key.name : p.key.value;
              out.set(p.value.name, { module: mod, imported: String(key) });
            }
          }
        }
      }
    }
  });
  return out;
}

// ---------------------------------------------------------------------------------------------------------
// Scopes and bindings
// ---------------------------------------------------------------------------------------------------------

const HTTP_VERBS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

export interface Scope {
  node: N;
  /** name -> every expression assigned to it in this function (declarations, destructuring sources, reassignments). */
  bindings: Map<string, N[]>;
  /** Parameter names. */
  params: Set<string>;
  /** Parameter names that hold user input (route-handler `params` / `searchParams`, `formData`). */
  taintedParams: Set<string>;
}

const scopeCache = new WeakMap<object, Scope>();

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
    default:
      break;
  }
}

export function fnName(fn: N, ancestors: N[]): string | null {
  if (fn.id?.name) return fn.id.name;
  if ((fn.type === 'ObjectMethod' || fn.type === 'ClassMethod') && fn.key?.type === 'Identifier') return fn.key.name;
  const parent = ancestors[ancestors.length - 1];
  if (parent?.type === 'VariableDeclarator' && parent.id.type === 'Identifier') return parent.id.name;
  if (parent?.type === 'ObjectProperty' && parent.key.type === 'Identifier') return parent.key.name;
  if (parent?.type === 'AssignmentExpression') {
    const c = chainOf(parent.left);
    if (c) return c[c.length - 1]!;
  }
  return null;
}

export function scopeOf(node: N, ancestors: N[] = []): Scope {
  const hit = scopeCache.get(node);
  if (hit) return hit;
  const scope: Scope = { node, bindings: new Map(), params: new Set(), taintedParams: new Set() };
  scopeCache.set(node, scope);
  const add = (name: string, init: N): void => {
    const list = scope.bindings.get(name);
    if (list) list.push(init);
    else scope.bindings.set(name, [init]);
  };
  if (isFunctionNode(node)) {
    const handler = HTTP_VERBS.has(fnName(node, ancestors) ?? '');
    node.params.forEach((p: N, i: number) => {
      const names: string[] = [];
      patternNames(p, names);
      for (const nm of names) scope.params.add(nm);
      const inner = p.type === 'AssignmentPattern' ? p.left : p;
      if (inner.type === 'ObjectPattern') {
        const fromPattern = names.filter((nm) => nm === 'searchParams' || (handler && i > 0) || (handler && nm === 'params') || nm === 'formData');
        for (const nm of fromPattern) scope.taintedParams.add(nm);
      } else if (inner.type === 'Identifier') {
        const typeName = inner.typeAnnotation?.typeAnnotation?.typeName?.name;
        if (inner.name === 'formData' || typeName === 'FormData' || (handler && i > 0)) scope.taintedParams.add(inner.name);
      }
    });
  }
  const body = isFunctionNode(node) ? node.body : node;
  if (body) {
    walkShallow(body, (n) => {
      if (n.type === 'VariableDeclarator' && n.init) {
        const names: string[] = [];
        patternNames(n.id, names);
        const init = unwrap(n.init);
        const urlLike = (init.type === 'NewExpression' && unwrap(init.callee).name === 'URL') || (init.type === 'MemberExpression' && !init.computed && init.property.name === 'nextUrl');
        for (const nm of names) {
          // `const { origin } = new URL(request.url)` is the site's own origin, not user data
          if (urlLike && n.id.type === 'ObjectPattern' && ORIGIN_PARTS.has(nm)) add(nm, { type: 'StringLiteral', value: '' });
          else add(nm, n.init);
        }
      } else if (n.type === 'AssignmentExpression' && n.left.type === 'Identifier') {
        add(n.left.name, n.right);
      } else if ((n.type === 'ForOfStatement' || n.type === 'ForInStatement') && n.left.type === 'VariableDeclaration') {
        const names: string[] = [];
        for (const d of n.left.declarations) patternNames(d.id, names);
        for (const nm of names) add(nm, n.right);
      }
    });
  }
  return scope;
}

/** Scope chain (innermost first) for a node given its ancestors (root first, as `walk` provides). */
export function scopeChain(ancestors: N[], program: N): Scope[] {
  const chain: Scope[] = [];
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const a = ancestors[i];
    if (isFunctionNode(a)) chain.push(scopeOf(a, ancestors.slice(0, i)));
  }
  chain.push(scopeOf(program.program ?? program));
  return chain;
}

export function enclosingFunction(ancestors: N[]): N | null {
  for (let i = ancestors.length - 1; i >= 0; i--) if (isFunctionNode(ancestors[i])) return ancestors[i];
  return null;
}

// ---------------------------------------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------------------------------------

const REQ_ROOTS = new Set(['req', 'request', '_req']);
const REQ_PROPS = new Set(['query', 'params', 'body', 'headers', 'cookies', 'signedCookies', 'url', 'originalUrl', 'nextUrl', 'hostname', 'host', 'path', 'args', 'form', 'json', 'values', 'GET', 'POST', 'data', 'files', 'rawBody', 'payload', 'searchParams', 'baseUrl']);
const CTX_ROOTS = new Set(['ctx', 'c', 'context']);
const EVENT_PROPS = new Set(['body', 'queryStringParameters', 'pathParameters', 'headers', 'rawQueryString', 'multiValueQueryStringParameters']);
const REQ_CALLS = new Set(['get', 'header', 'param', 'query', 'json', 'formData', 'text', 'body', 'queries', 'headers', 'cookie', 'arrayBuffer']);

/** Only `query` and `body` can carry nested objects (operator injection); params/headers/cookies are strings. */
const OBJECT_PROPS = new Set(['query', 'body', 'json', 'GET', 'POST', 'form', 'args', 'payload', 'data']);

/** True when a member chain / call chain is plainly request data: req.query.x, request.nextUrl.searchParams, c.req.query('x'). */
export function isRequestSource(n: N): boolean {
  const x = unwrap(n);
  if (!x) return false;
  if (x.type === 'CallExpression' || x.type === 'OptionalCallExpression') {
    const callee = unwrap(x.callee);
    if (callee.type !== 'MemberExpression' && callee.type !== 'OptionalMemberExpression') return false;
    if (callee.computed || callee.property.type !== 'Identifier') return false;
    const base = chainOf(callee.object);
    if (!base || !REQ_CALLS.has(callee.property.name)) return false;
    return isReqChain(base, true);
  }
  const chain = chainOf(x);
  if (!chain) return false;
  return isReqChain(chain, false);
}

function isReqChain(chain: string[], isCall: boolean): boolean {
  const root = chain[0]!;
  if (REQ_ROOTS.has(root)) return isCall ? chain.length === 1 || REQ_PROPS.has(chain[1]!) : chain.length > 1 && REQ_PROPS.has(chain[1]!);
  if (CTX_ROOTS.has(root)) {
    const second = chain[1];
    if (second === 'req' || second === 'request') return isCall ? chain.length === 2 || REQ_PROPS.has(chain[2]!) : chain.length > 2 && REQ_PROPS.has(chain[2]!);
    if (root !== 'c' && second && REQ_PROPS.has(second)) return !isCall || chain.length > 1;
    return false;
  }
  if (root === 'event' && chain.length > 1) return EVENT_PROPS.has(chain[1]!);
  return false;
}

// ---------------------------------------------------------------------------------------------------------
// Taint evaluation
// ---------------------------------------------------------------------------------------------------------

const CASTS = new Set(['Number', 'parseInt', 'parseFloat', 'Boolean', 'BigInt', 'encodeURIComponent', 'isNaN', 'isFinite', 'ObjectId', 'ObjectID', 'toNumber', 'toInt']);
const PASS_FUNCS = new Set(['String', 'decodeURIComponent', 'decodeURI', 'unescape', 'atob', 'trunc', 'toString', 'String.raw']);
const PASS_METHODS = new Set(['trim', 'trimStart', 'trimEnd', 'toString', 'toLowerCase', 'toUpperCase', 'replace', 'replaceAll', 'slice', 'substring', 'substr', 'split', 'concat', 'get', 'getAll', 'at', 'pop', 'shift', 'normalize', 'join', 'valueOf', 'padStart', 'padEnd', 'decode', 'parse', 'toLocaleLowerCase', 'toLocaleUpperCase']);
const PASS_STATICS = new Set(['JSON.parse', 'path.join', 'path.resolve', 'path.normalize', 'url.parse', 'querystring.parse', 'qs.parse', 'Object.assign', 'Object.values', 'Object.entries', 'Array.from']);

const MAX_DEPTH = 12;

export interface TaintOptions {
  /** Only count values that can be objects (req.body / req.query), for NoSQL operator injection. */
  objectish?: boolean;
}

/** Is the expression user-controlled? Follows same-file bindings; unknown calls do not propagate. */
export function isTainted(expr: N, chain: Scope[], opts: TaintOptions = {}, depth = 0, seen = new Set<N>()): boolean {
  const x = unwrap(expr);
  if (!x || depth > MAX_DEPTH || seen.has(x)) return false;
  seen.add(x);
  const rec = (e: N): boolean => isTainted(e, chain, opts, depth + 1, seen);
  switch (x.type) {
    case 'Identifier': {
      for (const scope of chain) {
        if (scope.taintedParams.has(x.name)) return !opts.objectish;
        const inits = scope.bindings.get(x.name);
        if (inits) return inits.some(rec);
        if (scope.params.has(x.name)) return false;
      }
      return false;
    }
    case 'MemberExpression':
    case 'OptionalMemberExpression': {
      if (isOwnOriginPart(x)) return false;
      if (isRequestSource(x)) return opts.objectish ? objectSource(x) : true;
      return rec(x.object);
    }
    case 'CallExpression':
    case 'OptionalCallExpression': {
      if (isRequestSource(x)) return opts.objectish ? objectSource(x) : true;
      const callee = unwrap(x.callee);
      if (opts.objectish) {
        // string-producing calls (String(x), x.trim()) are casts; only parsers keep an object
        const full = callee.type === 'MemberExpression' ? chainOf(callee)?.join('.') : null;
        return !!full && (full === 'JSON.parse' || full === 'Object.assign') && x.arguments.some(rec);
      }
      if (callee.type === 'Identifier') {
        if (CASTS.has(callee.name)) return false;
        if (PASS_FUNCS.has(callee.name)) return x.arguments.some(rec);
        return false;
      }
      if ((callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') && !callee.computed && callee.property.type === 'Identifier') {
        const full = chainOf(callee)?.join('.');
        if (full && PASS_STATICS.has(full)) return x.arguments.some(rec);
        if (full && /(?:^|\.)(?:Number|parseInt)$/.test(full)) return false;
        if (PASS_METHODS.has(callee.property.name)) return rec(callee.object);
      }
      return false;
    }
    case 'NewExpression': {
      const c = unwrap(x.callee);
      if (c.type === 'Identifier' && (c.name === 'URL' || c.name === 'URLSearchParams') && x.arguments.length > 0) return rec(x.arguments[0]);
      return false;
    }
    case 'TemplateLiteral':
      return opts.objectish ? false : x.expressions.some(rec);
    case 'BinaryExpression':
      return x.operator === '+' && !opts.objectish ? rec(x.left) || rec(x.right) : false;
    case 'ConditionalExpression':
      return rec(x.consequent) || rec(x.alternate);
    case 'LogicalExpression':
      return rec(x.left) || rec(x.right);
    case 'AssignmentExpression':
      return rec(x.right);
    case 'SequenceExpression':
      return rec(x.expressions[x.expressions.length - 1]);
    case 'SpreadElement':
      return rec(x.argument);
    case 'ArrayExpression':
      return x.elements.some((e: N) => e && rec(e));
    case 'ObjectExpression':
      return x.properties.some((p: N) => (p.type === 'SpreadElement' ? rec(p.argument) : p.type === 'ObjectProperty' && rec(p.value)));
    default:
      return false;
  }
}

const ORIGIN_PARTS = new Set(['origin', 'protocol', 'port', 'host', 'hostname']);
const USER_DATA_PARTS = new Set(['query', 'body', 'params', 'headers', 'cookies', 'args', 'form', 'json', 'searchParams', 'GET', 'POST']);

/** `req.hostname`, `url.origin`, `request.nextUrl.origin`: the site's own origin, not a value the user chooses (headers excepted). */
function isOwnOriginPart(x: N): boolean {
  if (x.computed || x.property.type !== 'Identifier' || !ORIGIN_PARTS.has(x.property.name)) return false;
  const chain = chainOf(x.object);
  if (chain) return !chain.some((p) => USER_DATA_PARTS.has(p));
  const o = unwrap(x.object);
  return o.type === 'NewExpression' && unwrap(o.callee).name === 'URL' && !(o.arguments[0] && isUserDataText(o.arguments[0]));
}

function isUserDataText(n: N): boolean {
  const c = chainOf(n);
  return !!c && c.some((p) => USER_DATA_PARTS.has(p));
}

function objectSource(x: N): boolean {
  const target = x.type === 'CallExpression' || x.type === 'OptionalCallExpression' ? unwrap(x.callee).object : x;
  const chain = chainOf(target);
  if (!chain) return false;
  const root = chain[0]!;
  const idx = CTX_ROOTS.has(root) && (chain[1] === 'req' || chain[1] === 'request') ? 2 : 1;
  const prop = chain[idx];
  return !!prop && OBJECT_PROPS.has(prop);
}

export type UrlTaint = 'none' | 'path' | 'origin';

/**
 * How much of a URL-ish expression does the user control?
 *  origin: the whole value, or the scheme/host (`req.query.url`, `${req.query.host}/x`, `http://${h}`).
 *  path:   only text after a constant origin or a non-origin position (`https://api.x.com/u/${id}`).
 */
/** `req.url`, `request.url`, `request.nextUrl`, `req.originalUrl`: the URL of the request being served. */
function isRequestUrlRead(n: N): boolean {
  if (!n || (n.type !== 'MemberExpression' && n.type !== 'OptionalMemberExpression') || n.computed) return false;
  const obj = unwrap(n.object);
  return obj.type === 'Identifier' && /^(?:req|request|r|ctx)$/.test(obj.name) && n.property.type === 'Identifier' && /^(?:url|nextUrl|originalUrl|href)$/.test(n.property.name);
}

/**
 * A read of the Host / X-Forwarded-Host request header, possibly trimmed: `req.headers.host?.split(':')[0] ?? 'localhost'`,
 * `request.headers.get('x-forwarded-host')`, `req.get('host')`. A victim's browser sets these to your own host, so a
 * redirect built on them is not an open redirect (it can be one in an SSRF, which is why only the redirect rule asks).
 */
export function isHostHeaderRead(expr: N, chain: Scope[], depth = 0): boolean {
  let x = unwrap(expr);
  if (!x || depth > 4) return false;
  for (let guard = 0; guard < 8; guard++) {
    if (x.type === 'LogicalExpression' && unwrap(x.right).type === 'StringLiteral') x = unwrap(x.left);
    else if (x.type === 'LogicalExpression' && isHostHeaderRead(x.left, chain, depth + 1) && isHostHeaderRead(x.right, chain, depth + 1)) return true;
    else if ((x.type === 'MemberExpression' || x.type === 'OptionalMemberExpression') && x.computed && unwrap(x.property).type === 'NumericLiteral') x = unwrap(x.object);
    else if ((x.type === 'CallExpression' || x.type === 'OptionalCallExpression') && (unwrap(x.callee).type === 'MemberExpression' || unwrap(x.callee).type === 'OptionalMemberExpression') && /^(?:split|toLowerCase|trim|replace)$/.test(unwrap(x.callee).property?.name ?? '')) x = unwrap(unwrap(x.callee).object);
    else break;
  }
  const hostName = (v: unknown): boolean => typeof v === 'string' && /^(?:host|x-forwarded-host)$/i.test(v);
  if (x.type === 'Identifier') {
    for (const scope of chain) {
      const inits = scope.bindings.get(x.name);
      if (inits) return inits.length > 0 && inits.every((i) => isHostHeaderRead(i, chain, depth + 1));
      if (scope.params.has(x.name)) return false;
    }
    return false;
  }
  if (x.type === 'CallExpression' || x.type === 'OptionalCallExpression') {
    const c = unwrap(x.callee);
    if ((c.type !== 'MemberExpression' && c.type !== 'OptionalMemberExpression') || c.computed) return false;
    const a = unwrap(x.arguments[0]);
    return /^(?:get|header)$/.test(c.property.name) && a?.type === 'StringLiteral' && hostName(a.value);
  }
  if (x.type === 'MemberExpression' || x.type === 'OptionalMemberExpression') {
    const o = unwrap(x.object);
    const isHeaders = (o.type === 'MemberExpression' || o.type === 'OptionalMemberExpression') && !o.computed && o.property.name === 'headers';
    if (!isHeaders) return false;
    if (!x.computed) return hostName(x.property.name);
    const k = unwrap(x.property);
    return k.type === 'StringLiteral' && hostName(k.value);
  }
  return false;
}

export function urlTaint(expr: N, chain: Scope[], depth = 0, seen = new Set<N>()): UrlTaint {
  const x = unwrap(expr);
  if (!x || depth > MAX_DEPTH || seen.has(x)) return 'none';
  seen.add(x);
  const rec = (e: N): UrlTaint => urlTaint(e, chain, depth + 1, seen);
  switch (x.type) {
    case 'Identifier': {
      for (const scope of chain) {
        if (scope.taintedParams.has(x.name)) return 'origin';
        const inits = scope.bindings.get(x.name);
        if (inits) return worst(inits.map(rec));
        if (scope.params.has(x.name)) return 'none';
      }
      return 'none';
    }
    case 'TemplateLiteral': {
      const parts: Array<{ text: string } | { expr: N }> = [];
      x.quasis.forEach((q: N, i: number) => {
        parts.push({ text: q.value.cooked ?? '' });
        if (i < x.expressions.length) parts.push({ expr: x.expressions[i] });
      });
      return concatTaint(parts, chain, depth, seen);
    }
    case 'BinaryExpression': {
      if (x.operator !== '+') return 'none';
      const flat: N[] = [];
      const collect = (n: N): void => {
        const u = unwrap(n);
        if (u.type === 'BinaryExpression' && u.operator === '+') {
          collect(u.left);
          collect(u.right);
        } else flat.push(u);
      };
      collect(x);
      const parts = flat.map((f) => {
        const s = stringValue(f);
        return s !== null ? { text: s } : { expr: f };
      });
      return concatTaint(parts, chain, depth, seen);
    }
    case 'ConditionalExpression':
      return worst([rec(x.consequent), rec(x.alternate)]);
    case 'LogicalExpression':
      return worst([rec(x.left), rec(x.right)]);
    case 'AssignmentExpression':
      return rec(x.right);
    case 'NewExpression': {
      const c = unwrap(x.callee);
      if (c.type === 'Identifier' && c.name === 'URL' && x.arguments.length > 0) {
        // `new URL(path, 'https://api.x.com')`: a user value still wins when it is absolute, but that is the redirect
        // rule's concern; for requests it is reported as path control only.
        // `new URL(req.url)` / `new URL(request.url)`: the request's own URL, so the origin is this site's.
        if (x.arguments.length === 1 && isRequestUrlRead(unwrap(x.arguments[0]))) return 'path';
        const first = rec(x.arguments[0]);
        if (x.arguments.length > 1 && first === 'origin') return 'path';
        return first;
      }
      return 'none';
    }
    case 'CallExpression':
    case 'OptionalCallExpression': {
      const callee = unwrap(x.callee);
      // `url.toString()`: as tainted as `url` itself, and `new URL(req.url)` is only path control, not origin control
      if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier' && PASS_METHODS.has(callee.property.name) && !isRequestSource(x)) return rec(callee.object);
      if (isTainted(x, chain)) return 'origin';
      return 'none';
    }
    case 'MemberExpression':
    case 'OptionalMemberExpression':
      if (isOwnOriginPart(x)) return 'none';
      return isTainted(x, chain) || rec(x.object) !== 'none' ? 'origin' : 'none';
    case 'SequenceExpression':
      return rec(x.expressions[x.expressions.length - 1]);
    default:
      return isTainted(x, chain) ? 'origin' : 'none';
  }
}

function worst(list: UrlTaint[]): UrlTaint {
  if (list.includes('origin')) return 'origin';
  if (list.includes('path')) return 'path';
  return 'none';
}

/** Classify the constant text in front of a user value: does it already fix the origin? */
export function prefixFixesOrigin(prefix: string): boolean {
  if (/^[a-z][a-z0-9+.-]*:\/\/[^/?#\\]+[/?#]/i.test(prefix)) return true; // https://host/...
  // `https://api.example.com` + `${rest}` WITHOUT a trailing `/` is not safe: rest = `.evil.com` or `@evil.com` changes the host.
  if (/^\/[^/\\]/.test(prefix)) return true; // /path/...
  if (prefix === '' || /^[/\\]{1,2}$/.test(prefix)) return false;
  if (/^[a-z][a-z0-9+.-]*:\/*[^/?#]*$/i.test(prefix)) return false; // scheme, scheme://, scheme://partial-host
  return true; // other constant text (relative path, '?next=')
}

function concatTaint(parts: Array<{ text: string } | { expr: N }>, chain: Scope[], depth: number, seen: Set<N>): UrlTaint {
  let prefix = '';
  let seenExpr = false;
  let result: UrlTaint = 'none';
  for (const p of parts) {
    if ('text' in p) {
      if (!seenExpr) prefix += p.text;
      continue;
    }
    const t = urlTaint(p.expr, chain, depth + 1, seen);
    if (!seenExpr) {
      seenExpr = true;
      if (t === 'origin' && prefixFixesOrigin(prefix)) result = worst([result, 'path']);
      else result = worst([result, t]);
    } else if (t !== 'none') {
      result = worst([result, 'path']);
    }
  }
  return result;
}

// ---------------------------------------------------------------------------------------------------------
// Guards (allowlist / validation checks seen before a sink)
// ---------------------------------------------------------------------------------------------------------

/** Maximal simple member chains / identifiers inside a node, as dotted text. */
export function leafChains(node: N): string[] {
  const out: string[] = [];
  const go = (n: N): void => {
    const u = unwrap(n);
    if (!u) return;
    const c = chainOf(u);
    if (c) {
      out.push(c.join('.'));
      return;
    }
    if (u.type === 'CallExpression' || u.type === 'OptionalCallExpression') {
      // the callee object (`new URL(x).hostname` handled below); callee name itself is not a data leaf
      const callee = unwrap(u.callee);
      if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') go(callee.object);
    } else if (u.type === 'MemberExpression' || u.type === 'OptionalMemberExpression') {
      go(u.object);
      if (u.computed) go(u.property);
      return;
    }
    if (u.type === 'FunctionExpression' || u.type === 'ArrowFunctionExpression') return;
    for (const ch of childNodes(u)) {
      if (u.type === 'CallExpression' || u.type === 'OptionalCallExpression') {
        if (ch === u.callee) continue;
      }
      go(ch);
    }
  };
  go(node);
  return out;
}

/**
 * Keys naming the user value that reaches a sink: the leaf chains of the sink argument, the leaves its bindings were
 * built from, and bindings built from those (`const host = new URL(url).hostname`).
 */
export function dataKeys(args: N[], chain: Scope[]): Set<string> {
  const keys = new Set<string>();
  const queue: string[] = [];
  const push = (k: string): void => {
    if (!keys.has(k)) {
      keys.add(k);
      queue.push(k);
    }
  };
  for (const a of args) for (const l of leafChains(a)) push(l);
  const bindingsOf = (name: string): N[] => {
    for (const s of chain) {
      const b = s.bindings.get(name);
      if (b) return b;
    }
    return [];
  };
  // upstream
  for (let i = 0; i < queue.length && i < 200; i++) {
    const k = queue[i]!;
    const rootName = k.split('.')[0]!;
    for (const init of bindingsOf(rootName)) for (const l of leafChains(init)) push(l);
  }
  // downstream: bindings whose initializer touches a key
  for (let round = 0; round < 4; round++) {
    let grew = false;
    for (const s of chain) {
      for (const [name, inits] of s.bindings) {
        if (keys.has(name)) continue;
        if (inits.some((init) => leafChains(init).some((l) => matchesKey(l, keys)))) {
          keys.add(name);
          grew = true;
        }
      }
    }
    if (!grew) break;
  }
  return keys;
}

/** A leaf chain touches a key when equal, or one is a property path of the other (`parsed.hostname` vs `parsed`). */
export function matchesKey(leaf: string, keys: Set<string>): boolean {
  if (keys.has(leaf)) return true;
  for (const k of keys) {
    if (leaf.startsWith(`${k}.`) || k.startsWith(`${leaf}.`)) {
      // `body.type` must not count as touching `body.url`: only prefix relations count, which is what startsWith gives.
      return true;
    }
  }
  return false;
}

export function touchesKeys(node: N, keys: Set<string>): boolean {
  return leafChains(node).some((l) => matchesKey(l, keys));
}

export type GuardStrength = 'none' | 'weak' | 'strong';

const SAFE_FN_NAME = /(?:allow|whitelist|white_list|trust|permit|safe|same.?origin|is.?(?:relative|internal|local|private|public)|ssrf|sanitiz|check|verify|assert|valid|redirect.?to|host)/i;
const NOT_A_GUARD_NAME = /^(?:is|validate|check)?(?:valid)?(?:url|uri|ip|http|https|email|string|number|int|integer|uuid|empty|nil|defined|object|array)$/i;

export interface GuardOptions {
  /** `redirect`: a prefix check like startsWith('/') is only a weak guard. `request`: startsWith needs a host-fixing prefix. */
  mode: 'redirect' | 'request' | 'origin';
}

/**
 * Look through the enclosing functions for a check on the sink's value that happens before the sink:
 * comparison with a constant, `list.includes(v)` / `set.has(v)`, a regex test, a startsWith on a fixed prefix,
 * or a call to something named like `isAllowed…` / `validate…` that receives the value.
 */
export function guardStrength(sinkNode: N, args: N[], ancestors: N[], program: N, opts: GuardOptions): GuardStrength {
  const chain = scopeChain(ancestors, program);
  const keys = dataKeys(args, chain);
  if (keys.size === 0) return 'none';
  let best: GuardStrength = 'none';
  let relativeStart = false;
  let relativeNotDouble = false;
  const consider = (g: GuardStrength): void => {
    if (g === 'strong' || (g === 'weak' && best === 'none')) best = g;
  };
  const scanRoots: N[] = [];
  for (let i = ancestors.length - 1; i >= 0; i--) if (isFunctionNode(ancestors[i])) scanRoots.push(ancestors[i]);
  if (scanRoots.length === 0) scanRoots.push(program.program ?? program);
  const seenNodes = new Set<N>();
  // A guard written inside the sink's own argument: `'Access-Control-Allow-Origin': isAllowed(origin) ? origin : fallback`.
  const inlineTests: N[] = [];
  for (const a of args) {
    const x = unwrap(a);
    if (x.type === 'ConditionalExpression') inlineTests.push(x.test);
    else if (x.type === 'LogicalExpression' && x.operator === '&&') inlineTests.push(x.left);
  }
  const inlineSet = new Set<N>();
  for (const t of inlineTests) walk(t, (n) => void inlineSet.add(n));
  const rootsToScan = [...scanRoots, ...inlineTests];
  for (const root of rootsToScan) {
    walk(root, (n) => {
      if (n === sinkNode || seenNodes.has(n)) return n === sinkNode ? false : undefined;
      if (!inlineSet.has(n) && n.start != null && sinkNode.start != null && n.start >= sinkNode.start) return undefined;
      seenNodes.add(n);
      if (n.type === 'BinaryExpression' && /^(?:===|==|!==|!=)$/.test(n.operator)) {
        const lt = touchesKeys(n.left, keys);
        const rt = touchesKeys(n.right, keys);
        if (lt !== rt) {
          const other = lt ? n.right : n.left;
          const mine = lt ? n.left : n.right;
          // typeof x === 'string' and null / undefined / empty checks are not allowlists
          if (unwrap(mine).type === 'UnaryExpression') return undefined;
          const o = unwrap(other);
          const s = stringValue(o);
          if (o.type === 'NullLiteral' || (o.type === 'Identifier' && o.name === 'undefined') || s === '' || o.type === 'BooleanLiteral' || o.type === 'NumericLiteral') return undefined;
          if (s !== null && /^\/$/.test(s) && opts.mode === 'redirect') return undefined;
          if (s !== null && s.length === 1 && opts.mode === 'redirect') {
            // x[0] === '/' style
            relativeStart = true;
            return undefined;
          }
          if (o.type === 'StringLiteral' || o.type === 'Identifier' || o.type === 'MemberExpression' || o.type === 'TemplateLiteral') consider('strong');
        }
      } else if (n.type === 'CallExpression' || n.type === 'OptionalCallExpression') {
        const callee = unwrap(n.callee);
        const name = calleeName(n) ?? '';
        const isMember = callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression';
        // `ALLOWED_ORIGINS.includes(origin)`: the receiver is a named constant / allowlist, even when the same constant is also the fallback value in the sink argument.
        const allowlistReceiver = isMember && callee.object.type === 'Identifier' && (/^[A-Z][A-Z0-9_]{2,}$/.test(callee.object.name) || /allow|trusted|whitelist|permitted|origins$/i.test(callee.object.name));
        const objectTouches = isMember && !allowlistReceiver && touchesKeys(callee.object, keys);
        const argTouches = n.arguments.some((a: N) => touchesKeys(a, keys));
        if (isMember && /^(?:includes|has|indexOf|some|every|find|findIndex|get|test|match|exec)$/.test(name)) {
          if (name === 'test' || name === 'match' || name === 'exec') {
            let re = name === 'test' || name === 'exec' ? unwrap(callee.object) : unwrap(n.arguments[0]);
            if (re?.type === 'Identifier') {
              for (const sc of chain) {
                const inits = sc.bindings.get(re.name);
                if (inits) {
                  const lit = inits.find((i) => unwrap(i).type === 'RegExpLiteral');
                  if (lit) re = unwrap(lit);
                  break;
                }
              }
            }
            const subject = name === 'test' || name === 'exec' ? n.arguments[0] : callee.object;
            if (re?.type === 'RegExpLiteral' && subject && touchesKeys(subject, keys)) consider(regexGuard(re.pattern, opts.mode));
          } else if (argTouches && !objectTouches) consider('strong');
          // `url.includes('x')` is a substring test, not an allowlist
        } else if (isMember && /^(?:startsWith|endsWith)$/.test(name) && objectTouches) {
          const lit = stringValue(n.arguments[0]);
          if (lit !== null) {
            if (name === 'startsWith') {
              if (opts.mode === 'redirect') {
                if (lit === '/') relativeStart = true;
                else if (lit === '//' || lit === '/\\') relativeNotDouble = true;
                else if (/^https?:\/\/[^/]+\/$/.test(lit) || /^\/[^/\\]/.test(lit)) consider('strong');
                else if (/^https?:\/\//.test(lit)) consider('weak');
              } else if (/^[a-z][a-z0-9+.-]*:\/\/[^/?#]+[/?#]/i.test(lit)) consider('strong');
            }
          }
        } else if (isMember && (name === 'charAt' || name === 'at') && objectTouches && opts.mode === 'redirect') {
          relativeStart = true;
        } else if (argTouches && !objectTouches && SAFE_FN_NAME.test(name) && !NOT_A_GUARD_NAME.test(name)) {
          consider('strong');
        } else if (argTouches && !isMember && /^(?:url_has_allowed_host_and_scheme|is_safe_url)$/.test(name)) {
          consider('strong');
        }
      }
      return undefined;
    });
  }
  if (opts.mode === 'redirect' && relativeStart) {
    if (relativeNotDouble) consider('strong');
    else if (best === 'none') consider('weak');
  }
  return best;
}

function regexGuard(pattern: string, mode: GuardOptions['mode']): GuardStrength {
  if (mode === 'redirect') {
    if (/^\^\\?\/(?:\(\?!|\[\^)/.test(pattern)) return 'strong';
    if (/^\^\\?\/\[\^\\?\/\\\\?\]/.test(pattern) || /^\^\\?\/\(\?!\\?\/\)/.test(pattern)) return 'strong';
    if (/^\^\\?\//.test(pattern)) return 'weak';
    return /[a-z0-9-]+\\?\.[a-z]{2,}/i.test(pattern) ? 'strong' : 'none';
  }
  return /[a-z0-9-]+\\?\.[a-z]{2,}/i.test(pattern) ? 'strong' : 'none';
}
