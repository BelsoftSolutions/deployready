/**
 * "Is this value one of the strings the developer wrote?" for JS / TS source, by text. Used by rules that fire on a value
 * interpolated into SQL or passed to eval: a value that was checked against a literal allowlist, picked from a literal map
 * or chosen by a ternary of literals can only ever be a string from the source file.
 *
 * Same-file text analysis only (taint-lite): it does not follow imports or control flow, so a guard that exists but does not
 * dominate the use is still trusted. Patterns are bounded to avoid ReDoS.
 */

const STR = String.raw`(?:'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")`;
const STRING_LITERAL_RE = new RegExp(`^${STR}$`);
const IDENT_RE = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*$/;

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** The text from the opening bracket at `start` to its matching close (strings and comments skipped), or null. */
function balanced(source: string, start: number): string | null {
  const open = source[start];
  const close = open === '[' ? ']' : open === '{' ? '}' : open === '(' ? ')' : '';
  if (!close) return null;
  let depth = 0;
  for (let i = start; i < source.length && i < start + 20000; i++) {
    const ch = source[i]!;
    if (ch === '"' || ch === "'" || ch === '`') {
      for (i++; i < source.length && source[i] !== ch; i++) if (source[i] === '\\') i++;
    } else if (ch === '/' && source[i + 1] === '/') {
      while (i < source.length && source[i] !== '\n') i++;
    } else if (ch === '/' && source[i + 1] === '*') {
      const end = source.indexOf('*/', i + 2);
      if (end < 0) return null;
      i = end + 1;
    } else if (ch === open) depth++;
    else if (ch === close && --depth === 0) return source.slice(start, i + 1);
  }
  return null;
}

/** `const NAME = <initializer>`: the initializer text (up to the end of the statement), or null. */
function initializerOf(source: string, name: string): string | null {
  const re = new RegExp(`\\b(?:const|let|var)\\s+${escapeRe(name)}\\s*(?::[^=\\n]{1,60})?=\\s*`, 'g');
  const m = re.exec(source);
  if (!m) return null;
  return initializerAt(source, m.index + m[0].length);
}

/** Every `const NAME = <initializer>` in the file (the same name is often declared in several functions). */
function initializersOf(source: string, name: string): string[] {
  const re = new RegExp(`\\bconst\\s+${escapeRe(name)}\\s*(?::[^=\\n]{1,60})?=\\s*`, 'g');
  const out: string[] = [];
  for (const m of source.matchAll(re)) {
    const init = initializerAt(source, m.index! + m[0].length);
    if (init === null) return [];
    out.push(init);
  }
  return out;
}

function initializerAt(source: string, start: number): string | null {
  const ch = source[start];
  if (ch === '[' || ch === '{') {
    const body = balanced(source, start);
    return body;
  }
  if (source.startsWith('new Set', start) || source.startsWith('new Map', start)) {
    const open = source.indexOf('(', start);
    const body = open >= 0 ? balanced(source, open) : null;
    return body ? `new Set${body}` : null;
  }
  if (ch === '`') {
    const end = source.indexOf('`', start + 1);
    return end < 0 ? null : source.slice(start, end + 1);
  }
  // single statement up to ; or end of line (a ternary may continue on the next lines)
  let end = start;
  let depth = 0;
  for (; end < source.length && end < start + 600; end++) {
    const c = source[end]!;
    if (c === '"' || c === "'") {
      for (end++; end < source.length && source[end] !== c; end++) if (source[end] === '\\') end++;
    } else if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (depth <= 0 && (c === ';' || c === '\n')) {
      const rest = source.slice(end + 1, end + 80).trimStart();
      if (c === ';' || !/^(?:[?:|&+]|\.)/.test(rest)) break;
    }
  }
  return source.slice(start, end).trim();
}

/** `['a', "b"]` / `new Set(['a'])` made only of string literals. */
function isLiteralCollection(text: string | null): boolean {
  if (!text) return false;
  const inner = text.replace(/^new Set\(/, '').replace(/\)$/, '');
  if (!/^\[[\s\S]*\]$/.test(inner)) return false;
  const body = inner.slice(1, -1).replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
  const parts = body.split(',').map((x) => x.trim()).filter(Boolean);
  return parts.every((p) => STRING_LITERAL_RE.test(p) || /^`[^`$]*`$/.test(p));
}

/** `{ a: 'x', 'b-c': "y" }` (values are string literals; keys are plain). */
function isLiteralValueMap(text: string | null): boolean {
  if (!text || text[0] !== '{') return false;
  const body = text.slice(1, -1).replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
  const parts = body.split(',').map((x) => x.trim()).filter(Boolean);
  return parts.length > 0 && parts.every((p) => new RegExp(`^(?:[\\w$]+|${STR})\\s*:\\s*(?:${STR}|\`[^\`$]*\`)$`).test(p));
}

function isObjectLiteral(text: string | null): boolean {
  return !!text && text[0] === '{';
}

/** Split `a ? b : c` at the top level; null when it is not a ternary. */
function splitTernary(expr: string): [string, string, string] | null {
  let depth = 0;
  let q = -1;
  for (let i = 0; i < expr.length; i++) {
    const c = expr[i]!;
    if (c === '"' || c === "'" || c === '`') {
      for (i++; i < expr.length && expr[i] !== c; i++) if (expr[i] === '\\') i++;
    } else if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    else if (depth === 0 && c === '?' && expr[i + 1] !== '?' && expr[i + 1] !== '.' && expr[i - 1] !== '?') {
      if (q < 0) q = i;
    } else if (depth === 0 && c === ':' && q >= 0) {
      return [expr.slice(0, q), expr.slice(q + 1, i), expr.slice(i + 1)];
    }
  }
  return null;
}

/** Split at a top-level (outside brackets and strings) occurrence of the single character `sep`. */
function splitTop(expr: string, sep: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let cur = '';
  for (let i = 0; i < expr.length; i++) {
    const c = expr[i]!;
    if (c === '"' || c === "'" || c === '`') {
      const start = i;
      for (i++; i < expr.length && expr[i] !== c; i++) if (expr[i] === '\\') i++;
      cur += expr.slice(start, i + 1);
      continue;
    }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    if (c === sep && depth === 0 && expr[i + 1] !== sep && expr[i - 1] !== sep) {
      out.push(cur);
      cur = '';
    } else cur += c;
  }
  out.push(cur);
  return out;
}


// ---- placeholder lists and clause lists ------------------------------------------------------------------------------

/** A string made only of SQL placeholders and their punctuation: `?`, `$1`, `(?, ?)`, `:a`-free. */
const PLACEHOLDER_CHARS = String.raw`[?$\d,\s()]*`;
const PLACEHOLDER_LIT_RE = new RegExp(`^(?:'${PLACEHOLDER_CHARS}'|"${PLACEHOLDER_CHARS}"|\`${PLACEHOLDER_CHARS}\`)$`);

/** The body of an arrow function that yields a placeholder (`'?'`, `'(?, ?)'`, `` `$${i + 1}` ``, `'$' + (i + 1)`). */
function isPlaceholderBody(body: string, params: string[]): boolean {
  const b = body.trim().replace(/^\(([\s\S]*)\)$/, '$1').trim();
  if (PLACEHOLDER_LIT_RE.test(b)) return true;
  const idx = String.raw`\(?\s*(?:${params.map(escapeRe).join('|') || '_'})\s*(?:\+\s*\d+\s*)?\)?`;
  if (new RegExp(`^'\\$'\\s*\\+\\s*${idx}$`).test(b)) return true;
  if (b[0] === '`' && b[b.length - 1] === '`') {
    const stripped = b.slice(1, -1).replace(/\$\{\s*(?:[\w$]+)\s*(?:\+\s*\d+\s*)?\}/g, (h) => (params.some((p) => new RegExp(`^\\$\\{\\s*${escapeRe(p)}\\s*(?:\\+\\s*\\d+\\s*)?\\}$`).test(h)) ? '1' : h));
    return new RegExp(`^${PLACEHOLDER_CHARS}$`).test(stripped);
  }
  return false;
}

/** `ids.map(() => '?').join(',')`, `'?'.repeat(n)`, `Array(n).fill('?').join(',')`, `Array.from({ length: n }, () => '?').join(',')`. */
function isPlaceholderList(expr: string): boolean {
  const e = expr.trim().replace(/^\(([\s\S]*)\)$/, '$1').trim();
  const lit = String.raw`(?:'${PLACEHOLDER_CHARS}'|"${PLACEHOLDER_CHARS}"|\`${PLACEHOLDER_CHARS}\`)`;
  if (new RegExp(`^${lit}\\.repeat\\([^;]{0,80}\\)(?:\\.(?:slice|trim)\\([^)]*\\))*$`).test(e)) return true;
  if (new RegExp(`\\.fill\\(\\s*${lit}\\s*\\)\\.join\\(`).test(e) && /^(?:new\s+)?Array\b/.test(e)) return true;
  const arrow = /^[\w$.\s[\]()]+?\.map\(\s*\(?([\w$,\s]*)\)?\s*=>\s*([\s\S]+)\)\s*\.join\(\s*(?:'[^']*'|"[^"]*"|`[^`$]*`)?\s*\)$/.exec(e);
  if (arrow) return isPlaceholderBody(arrow[2]!, arrow[1]!.split(',').map((x) => x.trim()).filter(Boolean));
  const from = /^Array\.from\(\s*\{[^}]*\}\s*,\s*\(?([\w$,\s]*)\)?\s*=>\s*([\s\S]+)\)\s*\.join\(/.exec(e);
  if (from) return isPlaceholderBody(from[2]!.replace(/\)\s*\.join\([\s\S]*$/, ''), from[1]!.split(',').map((x) => x.trim()).filter(Boolean));
  return false;
}

/** A template or concatenation made of placeholder lists and punctuation only: `(${ids.map(() => '?').join(',')})`. */
function isPlaceholderish(source: string, expr: string, seen: Set<string>, depth: number): boolean {
  const e = expr.trim();
  if (!e || depth > 6) return false;
  if (PLACEHOLDER_LIT_RE.test(e) || isPlaceholderList(e)) return true;
  if (e[0] === '`' && e[e.length - 1] === '`') {
    const holes = interpolationsOf(e);
    if (holes.length === 0) return false;
    const rest = e.slice(1, -1).replace(/\$\{[^}]*\}/g, '');
    return new RegExp(`^${PLACEHOLDER_CHARS}$`).test(rest) && holes.every((h) => isPlaceholderish(source, h, seen, depth + 1));
  }
  if (IDENT_RE.test(e) && !e.includes('.') && !seen.has(e)) {
    seen.add(e);
    const inits = initializersOf(source, e);
    return inits.length > 0 && !new RegExp(`\\b(?:let|var)\\s+${escapeRe(e)}\\b`).test(source) && inits.every((i) => isPlaceholderish(source, i, seen, depth + 1));
  }
  return false;
}

/** Top-level comma separated parts of `text` (the text between brackets). */
function splitArgs(text: string): string[] {
  return splitTop(text, ',').map((x) => x.trim()).filter(Boolean);
}

/** A string that is part of a SQL clause list: a literal, or a template whose holes are literal-backed (`${col} = ?`). */
function isSafeFragment(source: string, text: string, seen: Set<string>, depth: number): boolean {
  const t = text.trim();
  if (!t || t.startsWith('...')) return false;
  if (t[0] === '`' && t[t.length - 1] === '`') {
    const holes = interpolationsOf(t);
    return holes.every((h) => literalExpr(source, h, new Set(seen), depth + 1) || isPlaceholderish(source, h, new Set(), 0));
  }
  return literalExpr(source, t, new Set(seen), depth + 1);
}

/**
 * `name` is an array of SQL fragments written in the source: every initializer element, `name.push(...)` argument and
 * `name = [...]` element is a literal (or a template of literal-backed holes). Typical: `sets.push('a = ?')`.
 */
function isClauseList(source: string, name: string, seen: Set<string>, depth: number): boolean {
  if (depth > 6 || !IDENT_RE.test(name) || name.includes('.')) return false;
  const key = `list:${name}`;
  if (seen.has(key)) return false;
  seen.add(key);
  const n = escapeRe(name);
  const decl = new RegExp(`\\b(?:const|let|var)\\s+${n}\\s*(?::[^=\\n]{1,60})?=\\s*(?=\\[)`, 'g');
  const decls = [...source.matchAll(decl)];
  if (decls.length === 0) return false;
  const elements: string[] = [];
  for (const m of decls) {
    const body = balanced(source, m.index! + m[0].length);
    if (!body) return false;
    elements.push(...splitArgs(body.slice(1, -1)));
  }
  // reassignments: `name = [...]` (anything else may carry input)
  for (const m of source.matchAll(new RegExp(`(?:^|[^\\w$.])${n}\\s*=(?![=>])\\s*`, 'gm'))) {
    const at = m.index! + m[0].length;
    if (/(?:const|let|var)\s+$/.test(source.slice(Math.max(0, m.index! - 8), m.index! + m[0].indexOf(name[0]!)))) continue;
    if (source[at] !== '[') return false;
    const body = balanced(source, at);
    if (!body) return false;
    elements.push(...splitArgs(body.slice(1, -1)));
  }
  for (const m of source.matchAll(new RegExp(`(?:^|[^\\w$.])${n}\\.(?:push|unshift)\\(`, 'gm'))) {
    const body = balanced(source, m.index! + m[0].length - 1);
    if (!body) return false;
    elements.push(...splitArgs(body.slice(1, -1)));
  }
  // anything that grows the list another way (concat, spread into it, splice) is not tracked
  if (new RegExp(`(?:^|[^\\w$.])${n}\\.(?:concat|splice|fill)\\(|\\.\\.\\.${n}\\b|${n}\\s*\\[[^\\]]*\\]\\s*=(?!=)`).test(source)) return false;
  return elements.every((el) => isSafeFragment(source, el, seen, depth));
}

/** `OBJ` has only keys written in the file: an object literal with plain keys, extended only as `OBJ[k] = ...` with `k` literal-backed. */
function hasLiteralKeys(source: string, obj: string, seen: Set<string>, depth: number): boolean {
  if (depth > 6 || !IDENT_RE.test(obj) || obj.includes('.')) return false;
  const key = `keys:${obj}`;
  if (seen.has(key)) return false;
  seen.add(key);
  const init = initializerOf(source, obj);
  if (init === null || init[0] !== '{') return false;
  const body = init.slice(1, -1).replace(/\/\/[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
  const parts = splitArgs(body);
  if (!parts.every((p) => /^(?:[\w$]+|'[^'\n]*'|"[^"\n]*")\s*(?::|$|,)/.test(p) && !p.startsWith('...') && !p.startsWith('['))) return false;
  for (const m of source.matchAll(new RegExp(`(?:^|[^\\w$.])${escapeRe(obj)}\\s*\\[\\s*([^\\]]+?)\\s*\\]\\s*=(?!=)`, 'gm'))) {
    const k = m[1]!;
    if (!(STRING_LITERAL_RE.test(k) || (IDENT_RE.test(k) && !k.includes('.') && isLiteralBacked(source, k, new Set(seen), depth + 1)))) return false;
  }
  return !new RegExp(`Object\\.assign\\(\\s*${escapeRe(obj)}\\b|\\.\\.\\.${escapeRe(obj)}\\b.*=`).test(source);
}

/** `for (const NAME of ALLOWED)`, `ALLOWED.forEach((NAME) => ...)`: the loop variable walks a collection of the file's own strings. */
function isLoopVarOverLiteral(source: string, name: string, seen: Set<string>, depth: number): boolean {
  const n = escapeRe(name);
  const overLiteral = (expr: string): boolean => {
    const e = expr.trim();
    if (e[0] === '[') return isLiteralCollection(e);
    const keys = /^Object\.keys\(\s*([A-Za-z_$][\w$]*)\s*\)$/.exec(e);
    // a cycle (the keys are being judged right now, and this callback only walks them) adds no new source
    if (keys) return seen.has(`keys:${keys[1]!}`) || hasLiteralKeys(source, keys[1]!, new Set(seen), depth + 1);
    if (IDENT_RE.test(e) && !e.includes('.')) return isLiteralCollection(initializerOf(source, e));
    return false;
  };
  let found = false;
  for (const m of source.matchAll(new RegExp(`\\bfor\\s*\\(\\s*(?:const|let|var)\\s+${n}\\s+of\\s+([^)]+)\\)`, 'g'))) {
    if (!overLiteral(m[1]!)) return false;
    found = true;
  }
  for (const m of source.matchAll(new RegExp(`([A-Za-z_$][\\w$.]*(?:\\([^()]*\\))?)\\.(?:forEach|map|filter|flatMap|some|every)\\(\\s*\\(?\\s*${n}\\s*[,)=]`, 'g'))) {
    if (!overLiteral(m[1]!)) return false;
    found = true;
  }
  return found;
}

/** `Object.keys(OBJ).map((k) => \`${k} = ?\`).join(', ')` where OBJ only has keys written in the file. */
function isKeyClauseList(source: string, expr: string, seen: Set<string>, depth: number): boolean {
  const m = /^Object\.keys\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\.map\(\s*\(?\s*([\w$]+)\s*\)?\s*=>\s*([\s\S]+)\)\s*\.join\(/.exec(expr.trim());
  if (!m || !hasLiteralKeys(source, m[1]!, new Set(seen), depth + 1)) return false;
  const body = m[3]!.trim();
  const holes = body[0] === '`' ? interpolationsOf(body) : [];
  return body[0] === '`' && holes.length > 0 && holes.every((h) => h === m[2]!);
}

/** Is `expr` provably one of the literals in `source`? `seen` stops cycles. */
function literalExpr(source: string, expr: string, seen: Set<string>, depth: number): boolean {
  const e = expr.trim().replace(/^\(([\s\S]*)\)$/, '$1').trim().replace(/\s+as\s+(?:const|string)$/, '');
  if (!e || depth > 6) return false;
  if (STRING_LITERAL_RE.test(e) || /^`[^`$]*`$/.test(e)) return true;
  if (/^-?\d+(?:\.\d+)?$/.test(e)) return true;
  if (isPlaceholderList(e)) return true;
  if (isKeyClauseList(source, e, seen, depth)) return true;
  const joined = /^([A-Za-z_$][\w$]*)\.join\(\s*(?:'[^']*'|"[^"]*"|`[^`$]*`)?\s*\)$/.exec(e);
  if (joined && isClauseList(source, joined[1]!, seen, depth + 1)) return true;
  const plus = splitTop(e, '+');
  if (plus.length > 1) return plus.every((part) => literalExpr(source, part, seen, depth + 1));
  const t = splitTernary(e);
  if (t) return literalExpr(source, t[1], seen, depth + 1) && literalExpr(source, t[2], seen, depth + 1);
  // `MAP[x] || 'default'` / `MAP[x] ?? 'default'` / `MAP[x]`
  const dflt = /^(.*?)\s*(?:\|\||\?\?)\s*([\s\S]+)$/.exec(e);
  if (dflt) return literalExpr(source, dflt[1]!, seen, depth + 1) && literalExpr(source, dflt[2]!, seen, depth + 1);
  const lookup = /^([A-Za-z_$][\w$]*)\s*\[[^\]]+\]$/.exec(e);
  if (lookup) return isLiteralValueMap(initializerOf(source, lookup[1]!));
  if (IDENT_RE.test(e) && !e.includes('.')) return isLiteralBacked(source, e, seen, depth + 1);
  return false;
}

/** Collections / maps that `name` is checked against anywhere in the file: `ALLOWED.includes(name)`, `name in MAP`, ... */
function guardedByAllowlist(source: string, name: string): boolean {
  const n = escapeRe(name);
  const coll = (id: string): boolean => isLiteralCollection(initializerOf(source, id));
  for (const m of source.matchAll(new RegExp(`\\b([A-Za-z_$][\\w$]*)\\.(?:includes|has|indexOf)\\(\\s*${n}\\s*\\)`, 'g'))) {
    if (coll(m[1]!)) return true;
  }
  if (new RegExp(`\\[\\s*(?:${STR}\\s*,\\s*)*${STR}\\s*,?\\s*\\]\\.(?:includes|indexOf)\\(\\s*${n}\\s*\\)`).test(source)) return true;
  for (const m of source.matchAll(new RegExp(`Object\\.keys\\(\\s*([A-Za-z_$][\\w$]*)\\s*\\)\\.(?:includes|indexOf)\\(\\s*${n}\\s*\\)`, 'g'))) {
    if (isObjectLiteral(initializerOf(source, m[1]!))) return true;
  }
  for (const m of source.matchAll(new RegExp(`\\b${n}\\s+in\\s+([A-Za-z_$][\\w$]*)\\b`, 'g'))) {
    if (isObjectLiteral(initializerOf(source, m[1]!))) return true;
  }
  for (const m of source.matchAll(new RegExp(`(?:Object\\.hasOwn|Object\\.prototype\\.hasOwnProperty\\.call)\\(\\s*([A-Za-z_$][\\w$]*)\\s*,\\s*${n}\\s*\\)|\\b([A-Za-z_$][\\w$]*)\\.hasOwnProperty\\(\\s*${n}\\s*\\)`, 'g'))) {
    if (isObjectLiteral(initializerOf(source, (m[1] ?? m[2])!))) return true;
  }
  return false;
}

/** Every `name = <expr>` / `name += <expr>` assignment in the file (not `==`, not a declaration) has a literal right-hand side. */
function assignedOnlyLiterals(source: string, name: string, seen: Set<string>, depth: number): boolean {
  const re = new RegExp(`(?:^|[^\\w$.])${escapeRe(name)}\\s*(\\+?=)(?![=>])\\s*([^;\\n]+)`, 'gm');
  let count = 0;
  for (const m of source.matchAll(re)) {
    count++;
    // `x = x + ' AND y = ?'` / `x += ' AND y = ?'`: self-concatenation of literals
    const rhs = m[2]!.replace(/[,)]\s*$/, '').split('+').map((p) => (p.trim() === name ? "''" : p)).join('+');
    if (!literalExpr(source, rhs, seen, depth + 1)) return false;
  }
  return count > 0;
}

/** True when `name` can only hold a string that is written in this file. */
export function isLiteralBacked(source: string, name: string, seen: Set<string> = new Set(), depth = 0): boolean {
  if (seen.has(name) || depth > 6) return false;
  seen.add(name);
  const init = initializerOf(source, name);
  // the same `const` name declared in several functions: each declaration is judged on its own
  const inits = initializersOf(source, name);
  if (inits.length > 1 && !new RegExp(`\\b(?:let|var)\\s+${escapeRe(name)}\\b`).test(source) && inits.every((i) => !/^[[{]/.test(i) && literalExpr(source, i, new Set(seen), depth + 1))) return true;
  if (isLoopVarOverLiteral(source, name, seen, depth)) return true;
  const declared = new RegExp(`\\b(?:const|let|var)\\s+${escapeRe(name)}\\b`).test(source);
  if (declared && init !== null && !/^[[{]/.test(init) && literalExpr(source, init, seen, depth + 1)) {
    // `let x = 'a'; ... x = req.query.y` is not literal: every other assignment must be literal too.
    const others = new RegExp(`(?:^|[^\\w$.])${escapeRe(name)}\\s*\\+?=(?![=>])`, 'gm');
    const total = [...source.matchAll(others)].length;
    return total <= 1 || assignedOnlyLiterals(source, name, new Set(seen), depth);
  }
  if (guardedByAllowlist(source, name)) return true;
  // let x; if/switch: x = 'a' ... every assignment a literal
  if (declared && (init === null || init === '') && assignedOnlyLiterals(source, name, seen, depth)) return true;
  if (declared && init !== null && /^[[{]/.test(init)) return false;
  return false;
}

/** The expressions of the `${...}` holes on one source line, outermost only. */
export function interpolationsOf(line: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < line.length; i++) {
    if (line[i] === '$' && line[i + 1] === '{') {
      let depth = 1;
      let j = i + 2;
      for (; j < line.length && depth > 0; j++) {
        if (line[j] === '{') depth++;
        else if (line[j] === '}') depth--;
      }
      if (depth !== 0) return [];
      out.push(line.slice(i + 2, j - 1).trim());
      i = j - 1;
    }
  }
  return out;
}

/** Every `${...}` on `line` is a value that can only be one of the file's own literals. */
export function allInterpolationsLiteralBacked(source: string, line: string): boolean {
  const holes = interpolationsOf(line);
  if (holes.length === 0) return false;
  return holes.every((h) => (IDENT_RE.test(h) && (!h.includes('.') ? isLiteralBacked(source, h) : guardedByAllowlist(source, h))) || literalExpr(source, h, new Set(), 0));
}

/**
 * The argument of a call `fn(<args>)` starting at the `(` index: true when every top-level argument is a string literal, a
 * template without holes, or an identifier that is a const of such literals. Spread of keys (`...Object.keys(x)`) is ignored.
 */
export function callArgsAreConstant(source: string, openParen: number): boolean {
  const body = balanced(source, openParen);
  if (!body) return false;
  const inner = body.slice(1, -1);
  const args: string[] = [];
  let depth = 0;
  let cur = '';
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i]!;
    if (c === '"' || c === "'" || c === '`') {
      const start = i;
      for (i++; i < inner.length && inner[i] !== c; i++) if (inner[i] === '\\') i++;
      cur += inner.slice(start, i + 1);
      continue;
    }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
    if (c === ',' && depth === 0) {
      args.push(cur);
      cur = '';
    } else cur += c;
  }
  if (cur.trim()) args.push(cur);
  const last = args[args.length - 1]?.trim();
  if (!last) return false;
  // `new Function('a', 'b', body)`: every string is a parameter name or the body; judge them all. `eval(x)` has one.
  return args.every((a) => {
    const t = a.trim();
    if (!t) return true;
    if (t.startsWith('...')) return /^\.\.\.Object\.(?:keys|values)\(/.test(t);
    return literalExpr(source, t, new Set(), 0) || isConstLiteralText(source, t);
  });
}

/** `const code = \`...\``, a multi-line template or string concatenation of literals only. */
function isConstLiteralText(source: string, name: string): boolean {
  if (!IDENT_RE.test(name) || name.includes('.')) return false;
  const re = new RegExp(`\\bconst\\s+${escapeRe(name)}\\s*(?::[^=\\n]{1,40})?=\\s*`);
  const m = re.exec(source);
  if (!m) return false;
  let i = m.index + m[0].length;
  let sawLiteral = false;
  for (let guard = 0; guard < 400; guard++) {
    while (/\s/.test(source[i] ?? '')) i++;
    const c = source[i];
    if (c === '`') {
      let j = i + 1;
      for (; j < source.length && source[j] !== '`'; j++) {
        if (source[j] === '\\') j++;
        else if (source[j] === '$' && source[j + 1] === '{') return false;
      }
      i = j + 1;
    } else if (c === '"' || c === "'") {
      let j = i + 1;
      for (; j < source.length && source[j] !== c; j++) if (source[j] === '\\') j++;
      i = j + 1;
    } else return false;
    sawLiteral = true;
    while (/[ \t]/.test(source[i] ?? '')) i++;
    if (source[i] === '+') {
      i++;
      continue;
    }
    if (source[i] === '\n' && /^\s*\+/.test(source.slice(i, i + 40))) {
      i = source.indexOf('+', i) + 1;
      continue;
    }
    break;
  }
  const rest = source.slice(i, i + 3);
  return sawLiteral && /^(?:\s*;|\s*\n|\s*$|\s*\))/.test(rest);
}
