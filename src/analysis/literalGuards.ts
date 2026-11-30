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
  const start = m.index + m[0].length;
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

/** Is `expr` provably one of the literals in `source`? `seen` stops cycles. */
function literalExpr(source: string, expr: string, seen: Set<string>, depth: number): boolean {
  const e = expr.trim().replace(/^\(([\s\S]*)\)$/, '$1').trim().replace(/\s+as\s+(?:const|string)$/, '');
  if (!e || depth > 6) return false;
  if (STRING_LITERAL_RE.test(e) || /^`[^`$]*`$/.test(e)) return true;
  if (/^-?\d+(?:\.\d+)?$/.test(e)) return true;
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
