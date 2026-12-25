/**
 * Finds middleware that has a guard-like name but provably never rejects a request
 * (`app.use(security.updateAuthenticatedUsers())` only records who is signed in).
 *
 * The proof is deliberately narrow. It needs an Express-shaped `(req, res, next)`
 * body found in the project that does some work, always calls `next()`, never
 * answers, never throws, and hands the request only to functions that were also read and do not
 * throw. Anything else (package code, a body we cannot find, Koa/Hono/Fastify
 * shapes) keeps the name-based reading. Pure, no I/O.
 */
import * as path from 'path';
import { parse } from '@babel/parser';
import type { Node } from '@babel/types';
import { isAuthMiddleware } from './adapters/authMiddleware';

const JS_FILE = /\.[cm]?[jt]sx?$/;
const EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs'];
const MAX_DEPTH = 3;
const VERBS = new Set(['use', 'get', 'post', 'put', 'patch', 'delete', 'all']);
/** `res` methods that decorate the response without ending it. */
const RES_DECORATORS = new Set(['cookie', 'clearCookie', 'set', 'setHeader', 'header', 'append', 'vary', 'on', 'once', 'type', 'removeHeader']);
/** A call named like this may refuse by throwing (`jwt.verify(t, k)`), unless it reports through a callback. */
const ASSERTING = new Set(['require', 'ensure', 'assert', 'verify', 'check', 'validate', 'authenticate', 'authorize', 'authorise', 'enforce', 'protect', 'guard', 'must', 'deny', 'reject', 'forbid', 'abort', 'restrict']);

/** Built-ins that take request data and never throw on it. */
const HARMLESS_CALL = /^(?:Boolean|String|Number|Array\.isArray|console\.(?:log|info|warn|error|debug)|Date\.now|Object\.(?:keys|values|entries)|(?:jwt|jws|jsonwebtoken)\.decode)$/;

type Any = any; // eslint-disable-line @typescript-eslint/no-explicit-any

interface FileInfo {
  relPath: string;
  ast: Any;
  /** Top-level `const` / `function` declarations. */
  locals: Map<string, Any>;
  /** Local name -> import: `member` is null for a whole-module binding. */
  imports: Map<string, { spec: string; member: string | null }>;
  /** Exported name -> local name or the exported expression itself. */
  exports: Map<string, Any>;
  /** How many times each name is declared anywhere in the file (a shadowed name is not followed). */
  declared: Map<string, number>;
}

function walk(node: Any, visit: (n: Any, parent: Any) => void, parent: Any = null): void {
  if (!node || typeof node.type !== 'string') return;
  visit(node, parent);
  for (const key of Object.keys(node)) {
    if (key === 'leadingComments' || key === 'trailingComments' || key === 'innerComments' || key === 'typeAnnotation' || key === 'returnType') continue;
    const value = node[key];
    if (Array.isArray(value)) for (const child of value) walk(child, visit, node);
    else if (value && typeof value.type === 'string') walk(value, visit, node);
  }
}

function unwrap(n: Any): Any {
  while (n && ['TSAsExpression', 'TSSatisfiesExpression', 'TSNonNullExpression', 'TSTypeAssertion', 'ParenthesizedExpression'].includes(n.type)) n = n.expression;
  return n;
}

function isFunction(n: Any): boolean {
  return !!n && ['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression', 'ObjectMethod'].includes(n.type);
}

function requireSpec(n: Any): string | null {
  n = unwrap(n);
  return n?.type === 'CallExpression' && n.callee.type === 'Identifier' && n.callee.name === 'require' && n.arguments[0]?.type === 'StringLiteral' ? n.arguments[0].value : null;
}

function analyseFile(relPath: string, source: string): FileInfo | null {
  let ast: Any;
  try {
    ast = parse(source, { sourceType: 'unambiguous', errorRecovery: true, plugins: ['typescript', 'jsx', 'decorators-legacy'] });
  } catch {
    return null;
  }
  const info: FileInfo = { relPath, ast, locals: new Map(), imports: new Map(), exports: new Map(), declared: new Map() };
  const declare = (pattern: Any): void => {
    if (!pattern) return;
    if (pattern.type === 'Identifier') info.declared.set(pattern.name, (info.declared.get(pattern.name) ?? 0) + 1);
    else if (pattern.type === 'ObjectPattern') for (const p of pattern.properties) declare(p.type === 'RestElement' ? p.argument : p.value);
    else if (pattern.type === 'ArrayPattern') for (const e of pattern.elements) declare(e);
    else if (pattern.type === 'AssignmentPattern') declare(pattern.left);
    else if (pattern.type === 'RestElement') declare(pattern.argument);
  };
  walk(ast.program, (n) => {
    if (n.type === 'VariableDeclarator') declare(n.id);
    if (n.type === 'FunctionDeclaration' || n.type === 'ClassDeclaration') declare(n.id);
    if (isFunction(n)) for (const p of n.params) declare(p);
    if (n.type === 'ImportSpecifier' || n.type === 'ImportDefaultSpecifier' || n.type === 'ImportNamespaceSpecifier') declare(n.local);
    if (n.type === 'AssignmentExpression' && n.left.type === 'MemberExpression' && n.left.property.type === 'Identifier') {
      const o = n.left.object;
      if (o.type === 'Identifier' && o.name === 'exports') info.exports.set(n.left.property.name, n.right);
      else if (o.type === 'Identifier' && o.name === 'module' && n.left.property.name === 'exports') {
        const value = unwrap(n.right);
        if (value.type === 'ObjectExpression') {
          for (const p of value.properties) {
            if (p.type === 'ObjectProperty' && p.key.type === 'Identifier') info.exports.set(p.key.name, p.value);
          }
        } else info.exports.set('default', value);
      } else if (o.type === 'MemberExpression' && o.object.name === 'module' && o.property.name === 'exports') info.exports.set(n.left.property.name, n.right);
    }
  });

  const top = (stmt: Any, exported: boolean): void => {
    if (!stmt) return;
    if (stmt.type === 'FunctionDeclaration' && stmt.id) {
      info.locals.set(stmt.id.name, stmt);
      if (exported) info.exports.set(stmt.id.name, stmt);
      return;
    }
    if (stmt.type !== 'VariableDeclaration') return;
    for (const d of stmt.declarations) {
      const spec = requireSpec(d.init);
      if (spec && d.id.type === 'Identifier') info.imports.set(d.id.name, { spec, member: null });
      else if (spec && d.id.type === 'ObjectPattern') {
        for (const p of d.id.properties) {
          if (p.type === 'ObjectProperty' && p.key.type === 'Identifier' && p.value.type === 'Identifier') info.imports.set(p.value.name, { spec, member: p.key.name });
        }
      } else if (d.id.type === 'Identifier' && d.init && stmt.kind === 'const') {
        info.locals.set(d.id.name, d.init);
        if (exported) info.exports.set(d.id.name, d.init);
      }
    }
  };
  for (const stmt of ast.program.body) {
    if (stmt.type === 'ImportDeclaration') {
      for (const s of stmt.specifiers) {
        const member = s.type === 'ImportSpecifier' ? (s.imported.name ?? s.imported.value) : s.type === 'ImportDefaultSpecifier' ? 'default' : null;
        info.imports.set(s.local.name, { spec: stmt.source.value, member });
      }
    } else if (stmt.type === 'ExportNamedDeclaration') {
      top(stmt.declaration, true);
      if (!stmt.source) for (const s of stmt.specifiers) if (s.local && s.exported.name) info.exports.set(s.exported.name, s.local);
    } else if (stmt.type === 'ExportDefaultDeclaration') info.exports.set('default', stmt.declaration);
    else top(stmt, false);
  }
  return info;
}

interface Resolved {
  node: Any;
  file: FileInfo;
}

class Project {
  private readonly cache = new Map<string, FileInfo | null>();

  constructor(private readonly sources: Map<string, string>) {}

  file(relPath: string): FileInfo | null {
    let info = this.cache.get(relPath);
    if (info === undefined) {
      const source = this.sources.get(relPath);
      this.cache.set(relPath, (info = source === undefined ? null : analyseFile(relPath, source)));
    }
    return info;
  }

  private module(from: string, spec: string): FileInfo | null {
    if (!spec.startsWith('.')) return null;
    const base = path.posix.normalize(path.posix.join(path.posix.dirname(from), spec));
    const stem = base.replace(/\.(?:[cm]?js|jsx)$/, '');
    const hit = [base, ...EXTS.map((e) => stem + e), ...EXTS.map((e) => base + e), ...EXTS.map((e) => `${base}/index${e}`)].find((c) => this.sources.has(c));
    return hit ? this.file(hit) : null;
  }

  /** The declaration behind `name` or `ns.name` as written in `file`, or null when it cannot be followed. */
  resolve(expr: Any, file: FileInfo, depth = 0): Resolved | null {
    const n = unwrap(expr);
    if (!n || depth > MAX_DEPTH + 2) return null;
    if (isFunction(n)) return { node: n, file };
    if (n.type === 'Identifier') {
      if ((file.declared.get(n.name) ?? 0) > 1) return null;
      const imported = file.imports.get(n.name);
      if (imported) {
        const target = this.module(file.relPath, imported.spec);
        return target ? this.exported(target, imported.member ?? 'default', depth + 1) : null;
      }
      const local = file.locals.get(n.name);
      return local ? this.resolve(local, file, depth + 1) : null;
    }
    if (n.type === 'MemberExpression' && !n.computed && n.object.type === 'Identifier' && n.property.type === 'Identifier') {
      const imported = file.imports.get(n.object.name);
      if (!imported) {
        // A method of an object literal declared in this file (`const sessions = { put (k) {} }`).
        const object = (file.declared.get(n.object.name) ?? 0) === 1 ? unwrap(file.locals.get(n.object.name)) : null;
        if (object?.type !== 'ObjectExpression') return null;
        const member = object.properties.find((p: Any) => p.key?.type === 'Identifier' && p.key.name === n.property.name && !p.computed);
        const value = member?.type === 'ObjectMethod' ? member : unwrap(member?.value);
        return isFunction(value) ? { node: value, file } : null;
      }
      if ( imported.member !== null || (file.declared.get(n.object.name) ?? 0) > 1) return null;
      const target = this.module(file.relPath, imported.spec);
      return target ? this.exported(target, n.property.name, depth + 1) : null;
    }
    return { node: n, file };
  }

  private exported(file: FileInfo, name: string, depth: number): Resolved | null {
    const value = file.exports.get(name);
    return value ? this.resolve(value, file, depth) : null;
  }
}

/** True when `node` mentions one of `names` outside a nested function (those are inspected on their own). */
function mentions(node: Any, names: Set<string>): boolean {
  let hit = false;
  const scan = (n: Any): void => {
    if (hit || !n || typeof n.type !== 'string' || isFunction(n)) return;
    if (n.type === 'Identifier' && names.has(n.name)) {
      hit = true;
      return;
    }
    for (const key of Object.keys(n)) {
      if (key === 'property' && !n.computed) continue;
      if (key === 'key' && !n.computed && !n.shorthand) continue;
      const v = n[key];
      if (Array.isArray(v)) v.forEach(scan);
      else scan(v);
    }
  };
  scan(node);
  return hit;
}

function dotted(callee: Any): string {
  if (callee.type === 'Identifier') return callee.name;
  return callee.type === 'MemberExpression' && !callee.computed && callee.object.type === 'Identifier' ? `${callee.object.name}.${callee.property.name}` : '';
}

function calleeWords(callee: Any): string[] {
  const c = unwrap(callee);
  const name: string = c.type === 'Identifier' ? c.name : c.type === 'MemberExpression' && c.property.type === 'Identifier' ? c.property.name : '';
  return name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').split(/[^A-Za-z0-9]+| /).map((w) => w.toLowerCase());
}

function paramNames(fn: Any): Set<string> {
  const out = new Set<string>();
  for (const p of fn.params) walk(p, (n) => void (n.type === 'Identifier' && out.add(n.name)));
  return out;
}

/** `res.cookie(...)` and the like: writes to the response without ending it. */
function isDecorator(callee: Any, response: string): boolean {
  return callee.type === 'MemberExpression' && !callee.computed && callee.object.name === response && RES_DECORATORS.has(callee.property.name);
}

/** A string, RegExp, Map or Set operation: none of them throws on what a request holds. */
function isBuiltInRead(callee: Any, file: FileInfo): boolean {
  if (callee.type !== 'MemberExpression' || callee.computed) return false;
  if (callee.object.type === 'RegExpLiteral' || /^(?:substring|substr|slice|startsWith|endsWith|includes|indexOf)$/.test(callee.property.name)) return true;
  const object = callee.object.type === 'Identifier' && (file.declared.get(callee.object.name) ?? 0) === 1 ? unwrap(file.locals.get(callee.object.name)) : null;
  return object?.type === 'NewExpression' && /^(?:Weak)?(?:Map|Set)$/.test(object.callee.name) && /^(?:has|get|set|add)$/.test(callee.property.name);
}

/** A Node-style callback: its caller hands failures to it instead of throwing. */
function isErrorFirst(arg: Any): boolean {
  const fn = unwrap(arg);
  return isFunction(fn) && fn.params[0]?.type === 'Identifier' && /^_?(?:e|err|error)$/i.test(fn.params[0].name);
}

/** `request` plus every local that takes its value from it (`const token = req.headers.authorization`). */
function derivedFrom(body: Any, request: Set<string>): Set<string> {
  const names = new Set(request);
  const add = (pattern: Any): void => {
    walk(pattern, (n) => void (n.type === 'Identifier' && names.add(n.name)));
  };
  for (let size = -1; size !== names.size; ) {
    size = names.size;
    walk(body, (n) => {
      if (n.type === 'VariableDeclarator' && n.init && mentions(n.init, names)) add(n.id);
      else if (n.type === 'AssignmentExpression' && mentions(n.right, names)) add(n.left);
      else if ((n.type === 'ForOfStatement' || n.type === 'ForInStatement') && mentions(n.right, names)) add(n.left);
      else if (n.type === 'CallExpression' && (mentions(n.callee, names) || n.arguments.some((a: Any) => mentions(a, names)))) {
        for (const a of n.arguments) if (isFunction(unwrap(a))) for (const p of unwrap(a).params) add(p);
      }
    });
  }
  return names;
}

/** Could running this function body refuse the request by throwing, directly or in a function it hands the request to? */
function mayRefuse(project: Project, fn: Any, file: FileInfo, request: Set<string>, depth: number, response = ''): boolean {
  let refuses = false;
  const tainted = derivedFrom(fn.body, request);
  // Calls in an error-first callback run after the failure was already handed over; a `throw` there still counts.
  const reported = new Set<Any>();
  walk(fn.body, (n) => {
    if (n.type === 'CallExpression') for (const a of n.arguments) if (isErrorFirst(a)) walk(unwrap(a).body, (inner) => void reported.add(inner));
  });
  walk(fn.body, (n) => {
    if (refuses) return;
    if (n.type === 'ThrowStatement') refuses = true;
    // A helper that was given the request can still answer or drop it (`r.res.sendStatus(401)`, `r.destroy()`).
    else if (n.type === 'MemberExpression' && !n.computed && n.object.type === 'Identifier' && tainted.has(n.object.name) && /^(?:res|socket|destroy|connection|next)$/.test(n.property.name)) refuses = true;
    else if (n.type === 'NewExpression') refuses = n.arguments.some((a: Any) => mentions(a, tainted));
    else if (n.type === 'TaggedTemplateExpression') refuses = mentions(n.quasi, tainted);
    else if (n.type === 'CallExpression') {
      const callback = n.arguments.some((a: Any) => isFunction(unwrap(a)));
      if (!callback && calleeWords(n.callee).some((w) => ASSERTING.has(w))) refuses = true;
      else if (n.arguments.some((a: Any) => mentions(a, tainted)) && !HARMLESS_CALL.test(dotted(n.callee)) && !n.arguments.some(isErrorFirst) && !reported.has(n) && !isDecorator(n.callee, response) && !isBuiltInRead(n.callee, file)) {
        const target = depth < MAX_DEPTH ? project.resolve(n.callee, file) : null;
        if (!target || !isFunction(target.node) || n.arguments.some((a: Any) => a.type === 'SpreadElement')) refuses = true;
        else {
          // Only the parameters that receive the request carry it further.
          const passed = target.node.params.filter((_: Any, i: number) => n.arguments[i] && mentions(n.arguments[i], tainted));
          refuses = mayRefuse(project, target.node, target.file, paramNames({ params: passed }), depth + 1);
        }
      }
    }
  });
  return refuses;
}

/** An Express `(req, res, next)` function that provably lets every request through. */
function passesEveryRequest(project: Project, fn: Any, file: FileInfo): boolean {
  if (fn.params.length !== 3 || fn.generator) return false;
  const [req, res, next] = fn.params;
  if (res.type !== 'Identifier' || next.type !== 'Identifier') return false;
  if (req.type !== 'Identifier' && req.type !== 'ObjectPattern') return false;
  if (fn.body.type !== 'BlockStatement') return false;
  const request = paramNames({ params: [req] });
  // Destructuring the request may pull out what can answer or end it.
  if ([...request].some((n) => n === 'res' || n === 'socket')) return false;

  const isNextCall = (n: Any): boolean => {
    n = unwrap(n);
    return n?.type === 'CallExpression' && n.callee.type === 'Identifier' && n.callee.name === next.name && n.arguments.length === 0;
  };
  const alwaysNext = fn.body.body.some((s: Any) => (s.type === 'ExpressionStatement' && isNextCall(s.expression)) || (s.type === 'ReturnStatement' && isNextCall(s.argument)));
  if (!alwaysNext) return false;

  // A body that only calls `next()` (and perhaps logs) is an unfinished guard, not a recorder: its routes are
  // still meant to be protected, so a live probe that gets in must keep reporting the bypass.
  let works = false;
  walk(fn.body, (n) => {
    if (n.type === 'IfStatement' || n.type === 'ConditionalExpression' || n.type === 'LogicalExpression') works = true;
    else if (n.type === 'CallExpression' && !isNextCall(n) && !dotted(n.callee).startsWith('console.')) works = true;
  });
  if (!works) return false;

  let ok = true;
  // Every `return` of the middleware itself must hand on.
  const returns = (n: Any): void => {
    if (!ok || !n || typeof n.type !== 'string' || isFunction(n)) return;
    if (n.type === 'ReturnStatement' && !isNextCall(n.argument)) ok = false;
    for (const key of Object.keys(n)) {
      const v = n[key];
      if (Array.isArray(v)) v.forEach(returns);
      else returns(v);
    }
  };
  returns(fn.body);

  const parents = new Map<Any, Any>();
  walk(fn.body, (n, parent) => void parents.set(n, parent));
  for (const [n, parent] of parents) {
    if (!ok) break;
    if (n.type !== 'Identifier') continue;
    if (parent?.type === 'MemberExpression' && parent.property === n && !parent.computed) continue;
    if (parent?.type === 'ObjectProperty' && parent.key === n && !parent.shorthand) continue;
    if (n.name === 'arguments') ok = false;
    else if (n.name === next.name) ok = !!parent && isNextCall(parent) && parent.callee === n;
    else if (n.name === res.name) {
      if (parent?.type !== 'MemberExpression' || parent.object !== n || parent.computed) ok = false;
      else if (parent.property.name !== 'locals') {
        const call = parents.get(parent);
        ok = RES_DECORATORS.has(parent.property.name) && call?.type === 'CallExpression' && call.callee === parent && parents.get(call)?.type === 'ExpressionStatement';
      }
    } else if (n.name === 'req' || request.has(n.name)) {
      if (parent?.type === 'MemberExpression' && parent.object === n && !parent.computed && ['res', 'socket', 'destroy', 'connection', 'next'].includes(parent.property.name)) ok = false;
      else if ((parent?.type === 'VariableDeclarator' && parent.init === n) || (parent?.type === 'AssignmentExpression' && parent.right === n)) ok = false;
    }
  }
  return ok && !mayRefuse(project, fn, file, request, 0, res.name);
}

/** `guard` or `factory()` as written at a mount: the middleware function behind it, when the project holds it. */
function middlewareBody(project: Project, expr: Any, file: FileInfo): Resolved | null {
  const n = unwrap(expr);
  if (n.type !== 'CallExpression') {
    const target = project.resolve(n, file);
    return target && isFunction(target.node) ? target : null;
  }
  const factory = project.resolve(n.callee, file);
  if (!factory || !isFunction(factory.node)) return null;
  let body = factory.node.body;
  if (body.type === 'BlockStatement') {
    const returned: Any[] = [];
    const find = (s: Any): void => {
      if (!s || typeof s.type !== 'string' || isFunction(s)) return;
      if (s.type === 'ReturnStatement') returned.push(s.argument);
      for (const key of Object.keys(s)) {
        const v = s[key];
        if (Array.isArray(v)) v.forEach(find);
        else find(v);
      }
    };
    find(body);
    if (returned.length !== 1 || !returned[0]) return null;
    body = returned[0];
  }
  const inner = project.resolve(body, factory.file);
  return inner && isFunction(inner.node) ? inner : null;
}

const CANDIDATE = /\.\s*(?:use|get|post|put|patch|delete|all)\s*\(/;
// Every name `isAuthMiddleware` accepts holds one of these, so other files need no parse.
const GUARD_HINT = /auth|jwt|logged|login|passport|protect|session|token|user|role|permission|admin|staff|moderator|backoffice|deny|key/i;

/**
 * The same sources with every proven pass-through middleware argument replaced by
 * `0` (line numbers and offsets unchanged), so no later step reads its name as a guard.
 */
export function neutralisePassThrough(sources: Map<string, string>): Map<string, string> {
  const project = new Project(sources);
  const out = new Map(sources);
  for (const [relPath, source] of sources) {
    if (!JS_FILE.test(relPath) || !CANDIDATE.test(source) || !GUARD_HINT.test(source)) continue;
    const file = project.file(relPath);
    if (!file) continue;
    const spans: [number, number][] = [];
    walk(file.ast.program, (node) => {
      if (node.type !== 'CallExpression' || node.callee.type !== 'MemberExpression') return;
      const method: string = node.callee.property.name ?? '';
      if (!VERBS.has(method)) return;
      // A verb's last argument is its handler, never a guard.
      const args: Any[] = method === 'use' ? node.arguments : node.arguments.slice(0, -1);
      for (const arg of args.flatMap((a) => (a.type === 'ArrayExpression' ? a.elements : [a]))) {
        if (!arg || arg.type === 'SpreadElement' || !isAuthMiddleware(arg as Node)) continue;
        const target = middlewareBody(project, arg, file);
        if (target && passesEveryRequest(project, target.node, target.file)) spans.push([arg.start, arg.end]);
      }
    });
    if (!spans.length) continue;
    let text = source;
    for (const [start, end] of spans) text = text.slice(0, start) + '0' + text.slice(start + 1, end).replace(/[^\r\n]/g, ' ') + text.slice(end);
    out.set(relPath, text);
  }
  return out;
}
