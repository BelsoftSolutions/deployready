/**
 * Where does the value assigned to an HTML sink come from? (xss-sink precision, 0.8)
 * Answers from the file's AST, no cross-file flow:
 *   'static'  constants, imported config, calls with only constant arguments, sanitizer calls: nothing an attacker or visitor controls
 *   'self'    only values the same visitor typed into this page (local state set from inputs): self-XSS, not a vulnerability
 *   'other'   request data, fetched / stored / model output, props, anything not proven static or self
 * Also reports the JSX element the sink sits on (`<style>`, `<script type="application/ld+json">`).
 */
import { calleeName, chainOf, isFunctionNode, parseCached, scopeChain, scopeOf, unwrap, walk, type N, type Scope } from './web/taint';

export type SinkSource = 'static' | 'self' | 'other';
export interface SinkInfo {
  source: SinkSource;
  /** Lower-case JSX tag the sink attribute sits on, if any. */
  element: string | null;
  jsonLd: boolean;
  /** Static only because React renders it, but a component of the project's own is in the tree. */
  component?: boolean;
}

type Kind = 'static' | 'state' | 'dynamic';

/** Names of functions that make a string safe to place in HTML (or that say so). */
export const SANITIZER_NAME_RE = /^(?:safe|escape|sanitize|sanitise|purify|encodeHtml|encodeHTML|encodeForHtml|encodeURI(?:Component)?|htmlEscape|xss|filterXSS)|(?:Sanitize|Sanitise|Escape|Purify|Purified|Sanitized)\w*$|^(?:encode|escape|esc|escHtml|escHTML)$|^esc[A-Z_]\w*$|^(?:html|attr|text)(?:Esc|Escape)\w*$/;
const SANITIZER_ROOT_RE = /^(?:DOMPurify|purify|sanitizer|sanitizeHtml|xss|he|validator|escapeHtml|_|lodash)$/;
const FETCHY_RE = /\b(?:fetch|axios|supabase|prisma|db|http|request|ajax|readFile|query|localStorage|sessionStorage|openai|anthropic|llm|chat|ai)\b/i;
const PURE_GLOBALS = new Set(['JSON', 'Math', 'Object', 'Array', 'Number', 'String', 'Boolean', 'Date', 'Intl', 'encodeURIComponent', 'encodeURI']);
/** Calls whose result is a number, a boolean or a date string: it cannot carry markup. */
const NUMERIC_CALLS = new Set(['Number', 'parseInt', 'parseFloat', 'toFixed', 'toISOString', 'toLocaleDateString', 'toLocaleTimeString', 'toLocaleString', 'toDateString', 'getTime', 'getFullYear', 'Boolean', 'round', 'floor', 'ceil', 'abs', 'min', 'max', 'now']);
/** Property names that hold a number or a server-generated id. */
const NUMERIC_PROP_RE = /^(?:id|ids|index|idx|length|size|count|total|price|amount|quantity|qty|[a-z]+_id|[a-z]+Id|(?:lat|lng|lon|latitude|longitude)(?:_[a-z]+|[A-Z]\w*)?|[a-z]+_(?:lat|lng|lon))$/;
const NEUTRAL_CALLS = new Set(['stringify', 'String', 'Number', 'parseInt', 'parseFloat', 'toString', 'toFixed', 'toLocaleString', 'toLocaleDateString', 'toISOString', 'join', 'map', 'filter', 'slice', 'concat', 'replace', 'replaceAll', 'trim', 'toUpperCase', 'toLowerCase', 'entries', 'keys', 'values', 'flat', 'flatMap', 'reduce', 'padStart', 'padEnd', 'repeat', 'split', 'sort', 'reverse', 'Boolean', 'Math', 'Date', 'floor', 'round', 'ceil', 'min', 'max', 'abs']);

interface Ctx {
  chain: Scope[];
  program: N;
  states: Map<string, { setter: string; init: N }>; // state var -> setter name and initial value
  override: Map<string, Kind>;
  depth: number;
  seen: Set<N>;
  source: string;
  /** Set while walking the value; shared by every copy of the context. */
  flags: { component: boolean };
  /** Functions declared in this file whose body HTML-escapes (maps & < > to entities), whatever they are called. */
  escapers: Set<string>;
  /** Variables bound to a markdown-it style renderer that is created without `html: true`. */
  safeMarkdown: Set<string>;
}

const stateCache = new WeakMap<object, Map<string, { setter: string; init: N }>>();
function useStateMap(ast: N): Map<string, { setter: string; init: N }> {
  const hit = stateCache.get(ast);
  if (hit) return hit;
  const m = new Map<string, { setter: string; init: N }>();
  walk(ast.program ?? ast, (n) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'ArrayPattern' && n.init) {
      const init = unwrap(n.init);
      if (init.type === 'CallExpression' && calleeName(init) === 'useState') {
        const [a, b] = n.id.elements;
        if (a?.type === 'Identifier') m.set(a.name, { setter: b?.type === 'Identifier' ? b.name : '', init: init.arguments[0] });
      }
    }
  });
  stateCache.set(ast, m);
  return m;
}

function union(...ks: Kind[]): Kind {
  if (ks.includes('dynamic')) return 'dynamic';
  if (ks.includes('state')) return 'state';
  return 'static';
}

function kindsOf(nodes: N[], cx: Ctx): Kind {
  return union(...nodes.map((n) => kindOf(n, cx)), 'static');
}

/** A state variable is the visitor's own typing only when every use of its setter passes input / constants / other own state. */
function stateKind(name: string, cx: Ctx): Kind {
  const st = cx.states.get(name);
  if (st === undefined) return 'dynamic';
  const setter = st.setter;
  if (st.init && kindOf(st.init, { ...cx, depth: cx.depth + 1 }) === 'dynamic') return 'dynamic'; // useState(props.x)
  if (cx.seen.has(`state:${name}` as unknown as N)) return 'state';
  cx.seen.add(`state:${name}` as unknown as N);
  let ok = true;
  let calls = 0;
  const local = { ...cx, depth: cx.depth + 1 };
  walk(cx.program.program ?? cx.program, (n, anc) => {
    if (!ok) return false;
    if (n.type === 'Identifier' && n.name === setter && setter !== '') {
      const parent = anc[anc.length - 1];
      if (parent?.type === 'VariableDeclarator' || parent?.type === 'ArrayPattern') return undefined; // the declaration itself
      if (parent?.type === 'CallExpression' && parent.callee === n) {
        calls++;
        for (const a of parent.arguments) {
          const arg = unwrap(a);
          if (isFunctionNode(arg)) {
            const o = new Map(cx.override);
            for (const p of arg.params) if (p.type === 'Identifier') o.set(p.name, 'state');
            const body = arg.body.type === 'BlockStatement' ? arg.body.body.filter((s: N) => s.type === 'ReturnStatement').map((s: N) => s.argument).filter(Boolean) : [arg.body];
            if (kindsOf(body, { ...local, override: o }) === 'dynamic') ok = false;
          } else if (kindOf(arg, local) === 'dynamic') ok = false;
        }
      } else ok = false; // passed by reference (`.then(setHtml)`), assigned, returned...
    }
    return undefined;
  });
  cx.seen.delete(`state:${name}` as unknown as N);
  return ok && calls > 0 ? 'state' : ok ? 'static' : 'dynamic';
}

function rootKind(name: string, cx: Ctx): Kind {
  const o = cx.override.get(name);
  if (o) return o;
  if (cx.states.has(name)) return stateKind(name, cx);
  for (const sc of cx.chain) {
    const inits = sc.bindings.get(name);
    if (inits) {
      if (cx.depth > 5) return 'dynamic';
      const kinds: Kind[] = [];
      for (const init of inits) {
        if (cx.seen.has(init)) continue;
        cx.seen.add(init);
        kinds.push(kindOf(init, { ...cx, depth: cx.depth + 1 }));
        cx.seen.delete(init);
      }
      return union(...kinds, 'static');
    }
    if (sc.params.has(name)) return 'dynamic';
  }
  // Not declared in this file's functions or top level: an import (config, constants, icons) or a global.
  if (PURE_GLOBALS.has(name) || (CONFIG_GLOBAL_RE.test(name) && !importedNames(cx.program).has(name) && !cx.escapers.has(name))) return 'static';
  return importedNames(cx.program).has(name) ? 'static' : name === 'undefined' || name === 'Infinity' || name === 'NaN' ? 'static' : 'dynamic';
}

/** A function declared in this file (`const li = (t) => ...` or `function li(t) {...}`) that `name` refers to, or null (an import, a global, a parameter, anything else). */
function localFunction(name: string, cx: Ctx): N | null {
  for (const sc of cx.chain) {
    const inits = sc.bindings.get(name);
    if (inits) {
      const fns = inits.map((i: N) => unwrap(i)).filter((i: N) => isFunctionNode(i));
      return fns.length === 1 && fns.length === inits.length ? fns[0] : null;
    }
    if (sc.params.has(name)) return null;
  }
  let found: N = null;
  walk(cx.program.program ?? cx.program, (n) => {
    if (found) return false;
    if (n.type === 'FunctionDeclaration' && n.id?.name === name) found = n;
    return undefined;
  });
  return found;
}

/** `name` is bound (destructured or assigned) from a call that is handed an HTML escaper: `const { body } = makeReport({ esc, fmt })`. */
function injectedEscaper(name: string, cx: Ctx): boolean {
  for (const sc of cx.chain) {
    const inits = sc.bindings.get(name);
    if (!inits) continue;
    return inits.some((i: N) => {
      const c = unwrap(i);
      if (c.type !== 'CallExpression') return false;
      const names: string[] = [];
      for (const a of c.arguments) {
        const x = unwrap(a);
        if (x.type === 'Identifier') names.push(x.name);
        else if (x.type === 'ObjectExpression') for (const pr of x.properties) if (pr.type === 'ObjectProperty' && pr.key?.type === 'Identifier') names.push(pr.key.name);
      }
      return names.some((nm) => /^(?:esc|escape|escHtml|escHTML|escapeHtml|escapeHTML|sanitize|sanitizeHtml|escapeText|h)$/.test(nm));
    });
  }
  return false;
}

/** Kind of the value a local function returns when its parameters carry `argKinds` (closure variables are read from the enclosing scopes). */
function callLocal(fn: N, argKinds: Kind[], cx: Ctx): Kind | null {
  if (cx.depth > 5 || cx.seen.has(fn)) return null;
  const o = new Map(cx.override);
  fn.params.forEach((p: N, i: number) => {
    const names: string[] = [];
    collectNames(p, names);
    for (const nm of names) o.set(nm, argKinds[i] ?? 'static');
  });
  const body = fn.body;
  const exprs = body.type === 'BlockStatement' ? returnsOf(body) : [body];
  cx.seen.add(fn);
  const k = kindsOf(exprs, { ...cx, chain: [scopeOf(fn), ...cx.chain], override: o, depth: cx.depth + 1 });
  cx.seen.delete(fn);
  return k;
}

const importCache = new WeakMap<object, Set<string>>();
function importedNames(ast: N): Set<string> {
  const hit = importCache.get(ast);
  if (hit) return hit;
  const s = new Set<string>();
  for (const st of (ast.program ?? ast).body) if (st.type === 'ImportDeclaration' && st.importKind !== 'type') for (const sp of st.specifiers) s.add(sp.local.name);
  importCache.set(ast, s);
  return s;
}

function kindOf(raw: N, cx: Ctx): Kind {
  if (!raw) return 'static';
  if (raw.type === 'AwaitExpression') return 'dynamic';
  const n = unwrap(raw);
  switch (n.type) {
    case 'StringLiteral':
    case 'NumericLiteral':
    case 'BooleanLiteral':
    case 'NullLiteral':
    case 'BigIntLiteral':
    case 'RegExpLiteral':
    case 'TemplateElement':
      return 'static';
    case 'TemplateLiteral':
      return kindsOf(n.expressions, cx);
    case 'BinaryExpression':
      return kindsOf([n.left, n.right], cx);
    case 'LogicalExpression':
      return kindsOf([n.left, n.right], cx);
    case 'ConditionalExpression':
      return kindsOf([n.consequent, n.alternate], cx);
    case 'UnaryExpression':
      return kindOf(n.argument, cx);
    case 'SequenceExpression':
      return kindsOf(n.expressions, cx);
    case 'ObjectExpression':
      return kindsOf(n.properties.map((p: N) => (p.type === 'SpreadElement' ? p.argument : p.type === 'ObjectProperty' ? p.value : p.type === 'ObjectMethod' ? null : p)).filter(Boolean), cx);
    case 'ArrayExpression':
      return kindsOf(n.elements.filter(Boolean).map((e: N) => (e.type === 'SpreadElement' ? e.argument : e)), cx);
    case 'Identifier':
      return rootKind(n.name, cx);
    case 'MemberExpression':
    case 'OptionalMemberExpression': {
      const ch = chainOf(n);
      // `event.target.value`: what the visitor typed
      if (ch && ch.length >= 3 && /^(?:target|currentTarget)$/.test(ch[ch.length - 2]!) && ch[ch.length - 1] === 'value') return 'state';
      if (!n.computed && n.property.type === 'Identifier' && NUMERIC_PROP_RE.test(n.property.name)) return 'static';
      // `error.message` / `err.stack` in a catch block or an error screen: the runtime's own text, not something a visitor writes.
      if (!n.computed && n.property.type === 'Identifier' && /^(?:message|stack|name)$/.test(n.property.name)) {
        const o = unwrap(n.object);
        if (o.type === 'Identifier' && ERROR_NAME_RE.test(o.name) && !cx.override.has(o.name)) return 'static';
      }
      // `window.APP_CONFIG.title`, `CONFIG.brand`: a global settings object loaded from a local file
      if (ch && ch.length >= 2 && (ch[0] === 'window' || ch[0] === 'globalThis') && CONFIG_GLOBAL_RE.test(ch[1]!)) return 'static';
      // Build-time configuration: `process.env.X`, `import.meta.env.X` are set by the deployer, not by a visitor.
      if (ch && ch[0] === 'process' && ch[1] === 'env') return 'static';
      if (isImportMetaEnv(n)) return 'static';
      const base = kindOf(n.object, cx);
      return n.computed ? union(base, kindOf(n.property, cx)) : base;
    }
    case 'NewExpression': {
      const c = unwrap(n.callee);
      if (c.type === 'Identifier' && /^(?:Date|Map|Set|URL|Intl|Error)$/.test(c.name)) return kindsOf(n.arguments, cx);
      return 'dynamic';
    }
    case 'CallExpression':
    case 'OptionalCallExpression': {
      const callee = unwrap(n.callee);
      const name = (calleeName(n) ?? '').replace(/^_+(?=[a-z])/i, ''); // `this._escapeHTML(x)`
      const root = chainOf(callee)?.[0] ?? '';
      if (SANITIZER_NAME_RE.test(name) && (name !== 'encode' && name !== 'escape' ? true : SANITIZER_ROOT_RE.test(root) || root === name)) return 'static';
      if (/^sanitize|^purify$/i.test(name) && SANITIZER_ROOT_RE.test(root)) return 'static';
      // A function in this file that maps & < > " ' to entities is an escaper, whatever its name.
      if (callee.type === 'Identifier' && cx.escapers.has(callee.name)) return 'static';
      // markdown-it created without `html: true`, or marked / parse called with `sanitize: true`: raw HTML in the input is escaped.
      if (callee.type === 'MemberExpression' && callee.object.type === 'Identifier' && cx.safeMarkdown.has(callee.object.name) && /^(?:render|renderInline)$/.test(name)) return 'static';
      if (/^(?:marked|parse|parseInline)$/.test(name) && /^(?:marked|parse|parseInline)$/.test(root || name) && n.arguments[1] && /\bsanitize(?:r)?\s*:\s*(?:true|\w)/.test(cx.source.slice(unwrap(n.arguments[1]).start, unwrap(n.arguments[1]).end))) return 'static';
      // KaTeX escapes everything it does not understand; only `trust: true` (or a trust callback) lets `\\href` / `\\htmlData` through.
      if (/^(?:renderToString|render)$/.test(name) && /^katex$/i.test(root) && !katexTrusts(n)) return 'static';
      // `renderToString(<Message text={x} />)`: React escapes every value it renders from JSX.
      // Not so for raw-HTML props, spreads or dynamic URLs; a component of its own may do any of these, so it stays a note.
      if (/^(?:renderToString|renderToStaticMarkup)$/.test(name) && /^(?:JSXElement|JSXFragment)$/.test(unwrap(n.arguments[0] ?? n).type)) {
        const tree = jsxSafety(unwrap(n.arguments[0]));
        if (tree === 'component') cx.flags.component = true;
        if (tree !== 'unsafe') return 'static';
      }
      // `useMemo(() => value, [deps])` is as safe as `value`; the dependency array is not part of the result.
      if (name === 'useMemo' && n.arguments[0] && isFunctionNode(unwrap(n.arguments[0]))) {
        const f = unwrap(n.arguments[0]);
        const exprs = f.body.type === 'BlockStatement' ? returnsOf(f.body) : [f.body];
        return kindsOf(exprs, { ...cx, chain: [scopeOf(f), ...cx.chain], depth: cx.depth + 1 });
      }
      // `list.map(li)`: a function declared in this file passed by name is a callback like an inline one.
      const isFnRef = (a: N): boolean => unwrap(a).type === 'Identifier' && (name === 'map' || name === 'flatMap' || name === 'forEach' || name === 'filter' || name === 'reduce') && localFunction(unwrap(a).name, cx) !== null;
      const fn = n.arguments.filter((a: N) => isFunctionNode(unwrap(a))).concat(n.arguments.filter(isFnRef).map((a: N) => localFunction(unwrap(a).name, cx)));
      const plain = n.arguments.filter((a: N) => !isFunctionNode(unwrap(a)) && !isFnRef(a));
      const recv = callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression' ? kindOf(callee.object, cx) : null;
      const args = kindsOf(plain, cx);
      const calleeChain = chainOf(callee)?.join('.') ?? '';
      if (NUMERIC_CALLS.has(name) && !FETCHY_RE.test(calleeChain)) return 'static';
      // One character (`name.charAt(0)`, `name.slice(0, 1)`) cannot carry markup.
      if (isSingleCharCall(name, plain) && !FETCHY_RE.test(calleeChain)) return 'static';
      if (FETCHY_RE.test(calleeChain)) return 'dynamic';
      // Callbacks (`.map(([t, p]) => ...)`): their parameters carry what the receiver carries.
      let cb: Kind = 'static';
      for (const f of fn) {
        if (cx.seen.has(unwrap(f))) { cb = 'dynamic'; continue; } // a callback that (indirectly) maps itself: unknown
        if (cx.depth > 8) { cb = 'dynamic'; continue; }
        const o = new Map(cx.override);
        const pk = recv ?? args;
        const names: string[] = [];
        for (const p of unwrap(f).params) collectNames(p, names);
        for (const nm of names) o.set(nm, pk);
        const body = unwrap(f).body;
        const exprs = body.type === 'BlockStatement' ? returnsOf(body) : [body];
        cx.seen.add(unwrap(f));
        cb = union(cb, kindsOf(exprs, { ...cx, chain: [scopeOf(unwrap(f)), ...cx.chain], override: o, depth: cx.depth + 1 }));
        cx.seen.delete(unwrap(f));
      }
      if (recv !== null) {
        // `list.map((x) => '<li>' + escapeHtml(x) + '</li>')`: the result is made of what the callback returns, which already reflects its parameters
        if ((name === 'map' || name === 'flatMap') && fn.length > 0) return union(args, cb);
        if (NEUTRAL_CALLS.has(name) || recv !== 'dynamic') return union(recv, args, cb);
        return 'dynamic';
      }
      // A function of this file called directly: what it returns, with its parameters bound to what the call passes (an escaping helper makes a dynamic argument safe).
      if (callee.type === 'Identifier') {
        const local = localFunction(callee.name, cx);
        if (local && !cx.override.has(callee.name)) {
          const lk = callLocal(local, n.arguments.map((a: N) => kindOf(a, cx)), cx);
          if (lk !== null) return lk;
        } else if (!local && injectedEscaper(callee.name, cx)) return 'static';
      }
      // A plain call: a function of constants / own input is as safe as its arguments (it cannot read request data or the network by itself).
      if (callee.type === 'Identifier' && cx.depth < 6 && !FETCHY_RE.test(name)) return union(args, cb);
      return NEUTRAL_CALLS.has(name) ? union(args, cb) : 'dynamic';
    }
    default:
      return 'dynamic';
  }
}

const CONFIG_GLOBAL_RE = /^(?:CONFIG|SETTINGS|CONSTANTS|I18N|TRANSLATIONS|LABELS|STRINGS|MESSAGES|THEME|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:CONFIG|SETTINGS|CONSTANTS|LABELS|STRINGS|TEXTS?|I18N|DATA))$/;
const ERROR_NAME_RE = /^(?:err|error|ex|exc|exception)$/i;

/** Find functions whose own text escapes HTML entities, and markdown-it style renderers created without `html: true`. */
function scanHelpers(ast: N, source: string): { escapers: Set<string>; safeMarkdown: Set<string> } {
  const escapers = new Set<string>();
  const safeMarkdown = new Set<string>();
  walk(ast.program ?? ast, (n) => {
    if (n.type === 'FunctionDeclaration' && n.id && ESCAPES_RE.test(source.slice(n.start, Math.min(n.end, n.start + 600)))) escapers.add(n.id.name);
    if (n.type === 'VariableDeclarator' && n.id?.type === 'Identifier' && n.init) {
      const init = unwrap(n.init);
      if (isFunctionNode(init) && ESCAPES_RE.test(source.slice(init.start, Math.min(init.end, init.start + 600)))) escapers.add(n.id.name);
      if ((init.type === 'CallExpression' || init.type === 'NewExpression') && /^(?:markdownit|markdownIt|MarkdownIt)$/.test(calleeName(init) ?? (init.callee?.name ?? ''))) {
        if (!/\bhtml\s*:\s*true\b/.test(source.slice(init.start, init.end))) safeMarkdown.add(n.id.name);
      }
    }
    return undefined;
  });
  return { escapers, safeMarkdown };
}
const ESCAPES_RE = /&amp;|&lt;|&#0?39;|&quot;|&#x?[0-9a-f]+;/i;

/** `katex.renderToString(x, { trust: true })` or a trust callback: untrusted LaTeX can then emit links / attributes. */
function katexTrusts(call: N): boolean {
  const opts = call.arguments[1] ? unwrap(call.arguments[1]) : null;
  if (!opts) return false;
  if (opts.type !== 'ObjectExpression') return true; // options built elsewhere: cannot prove trust is off
  return opts.properties.some((p: N) => {
    if (p.type === 'SpreadElement') return true;
    const key = p.key?.type === 'Identifier' ? p.key.name : p.key?.value;
    if (key !== 'trust') return false;
    const v = p.type === 'ObjectProperty' ? unwrap(p.value) : null;
    return !(v && v.type === 'BooleanLiteral' && v.value === false);
  });
}

/** `import.meta.env` or `import.meta.env.X` (also `process.env` was handled by chain). */
function isImportMetaEnv(n: N): boolean {
  let cur: N = unwrap(n);
  while (cur && (cur.type === 'MemberExpression' || cur.type === 'OptionalMemberExpression')) {
    const obj: N = unwrap(cur.object);
    if (obj.type === 'MetaProperty' && !cur.computed && cur.property.type === 'Identifier' && cur.property.name === 'env') return true;
    cur = obj;
  }
  return false;
}

/** `charAt(i)`, `at(i)`, `slice(a, a+1)` with literal arguments: a single character. */
function isSingleCharCall(name: string, args: N[]): boolean {
  const num = (a: N | undefined): number | null => (a && unwrap(a).type === 'NumericLiteral' ? (unwrap(a).value as number) : null);
  if (name === 'charAt' || name === 'at') return args.length <= 1 && (args.length === 0 || num(args[0]) !== null);
  if (name === 'slice' || name === 'substring' || name === 'substr') {
    const a = num(args[0]);
    const b = num(args[1]);
    return a !== null && b !== null && (name === 'substr' ? b === 1 : b - a === 1);
  }
  return false;
}

function collectNames(p: N, out: string[]): void {
  if (!p) return;
  if (p.type === 'Identifier') out.push(p.name);
  else if (p.type === 'ObjectPattern') for (const q of p.properties) collectNames(q.type === 'RestElement' ? q.argument : q.value, out);
  else if (p.type === 'ArrayPattern') for (const e of p.elements) collectNames(e, out);
  else if (p.type === 'AssignmentPattern') collectNames(p.left, out);
  else if (p.type === 'RestElement') collectNames(p.argument, out);
}

function returnsOf(block: N): N[] {
  const out: N[] = [];
  walk(block, (n) => {
    if (isFunctionNode(n) && n !== block) return false;
    if (n.type === 'ReturnStatement' && n.argument) out.push(n.argument);
    return undefined;
  });
  return out;
}

const URL_ATTR_RE = /^(?:href|src|action|formAction|srcDoc|xlinkHref|data)$/;

/** What `renderToString` can emit for this JSX tree: escaped text only, whatever a component decides, or raw input. */
function jsxSafety(root: N): 'plain' | 'component' | 'unsafe' {
  let result: 'plain' | 'component' | 'unsafe' = 'plain';
  const walk = (n: N): void => {
    if (Array.isArray(n)) return n.forEach(walk);
    if (!n || typeof n.type !== 'string' || result === 'unsafe') return;
    if (n.type === 'JSXSpreadAttribute') result = 'unsafe';
    if (n.type === 'JSXAttribute') {
      const attr = String(n.name?.name);
      const literal = !n.value || n.value.type === 'StringLiteral' || n.value.type === 'Literal' || n.value.expression?.type === 'StringLiteral';
      if (attr === 'dangerouslySetInnerHTML' || (URL_ATTR_RE.test(attr) && !literal)) result = 'unsafe';
    }
    if (n.type === 'JSXOpeningElement' && !(n.name?.type === 'JSXIdentifier' && /^[a-z]/.test(n.name.name)) && result === 'plain') {
      if (!/(?:^|\.)Fragment$/.test(String(n.name?.name ?? n.name?.property?.name))) result = 'component';
    }
    for (const [key, child] of Object.entries(n)) if (key !== 'loc' && key !== 'leadingComments' && key !== 'trailingComments') walk(child);
  };
  walk(root);
  return result;
}

/** Classify the HTML-sink value that starts at `valueFrom` (absolute offset, `valueLen` chars long). null when the file cannot be parsed or the node is not found. */
export function classifySinkValue(relPath: string, source: string, valueFrom: number, valueLen: number): SinkInfo | null {
  const ast = parseCached(relPath, source);
  if (!ast) return null;
  let target: N = null;
  let targetAnc: N[] = [];
  walk(ast.program, (n, anc) => {
    if (n.start === valueFrom && n.end <= valueFrom + valueLen + 1 && n.type !== 'JSXExpressionContainer' && n.type !== 'JSXAttribute' && (!target || n.end > target.end)) {
      target = n;
      targetAnc = [...anc];
    }
    return n.end >= valueFrom && n.start <= valueFrom ? undefined : false;
  });
  if (!target) return null;
  let element: string | null = null;
  let jsonLd = false;
  for (let i = targetAnc.length - 1; i >= 0; i--) {
    const a = targetAnc[i];
    if (a.type === 'JSXOpeningElement') {
      element = a.name?.type === 'JSXIdentifier' ? String(a.name.name).toLowerCase() : null;
      jsonLd = a.attributes.some((at: N) => at.type === 'JSXAttribute' && at.name?.name === 'type' && /ld\+json/i.test(String(at.value?.value ?? '')));
      break;
    }
  }
  const helpers = scanHelpers(ast, source);
  const cx: Ctx = { chain: scopeChain(targetAnc, ast), program: ast, states: useStateMap(ast), override: new Map(), depth: 0, seen: new Set(), flags: { component: false }, source, escapers: helpers.escapers, safeMarkdown: helpers.safeMarkdown };
  const k = kindOf(target, cx);
  return { source: k === 'static' ? 'static' : k === 'state' ? 'self' : 'other', element, jsonLd, component: k === 'static' && cx.flags.component };
}
