import { interpolationsOf, isLiteralBacked } from './literalGuards';

/**
 * Trusted SQL text: a `${}` hole whose value went through an identifier-quoting / escaping helper (`quoteIdentifier`,
 * `escapeId`, `format('%I')`-style), is a dialect clause builder fed by the same helpers, or is a number. Such a value cannot
 * carry a request-derived string into the statement.
 */
const QUOTE_FN_RE = /(?:quote|escape|ident|sanitiz|format(?:Table|Column|Name|Schema|Identifier|Ident)|^q[A-Z_]|^q$)/i;
const CLAUSE_FN_RE = /(?:Clause|Suffix|Predicate|aliasedTupleSelect|TableName|ColumnName)$/;
const INPUT_RE = /\b(?:req|request|ctx|event)\b|\bsearchParams\b|\bformData\b|\bprocess\.argv\b|\b(?:params|body|query)\b/;
const WORDS = new Set(['true', 'false', 'null', 'undefined', 'typeof', 'length', 'this', 'new', 'await', 'async']);

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Balanced `(...)` starting at the `(` index; returns the end index (exclusive) or -1. */
function closeParen(s: string, open: number): number {
  let depth = 0;
  for (let i = open; i < s.length; i++) {
    if (s[i] === '(') depth++;
    else if (s[i] === ')' && --depth === 0) return i + 1;
  }
  return -1;
}

/** Remove every call to a quoting helper (and clause builder fed with no request input) from `expr`; report whether any was removed. */
function stripTrustedCalls(expr: string): { rest: string; removed: boolean } {
  let rest = expr;
  let removed = false;
  const re = /([A-Za-z_$][\w$]*(?:\??\.[A-Za-z_$][\w$]*)*)\s*\(/g;
  for (let guard = 0; guard < 20; guard++) {
    re.lastIndex = 0;
    let hit = false;
    for (let m = re.exec(rest); m; m = re.exec(rest)) {
      const callee = m[1]!.split(/\??\./).pop()!;
      const open = m.index + m[0].length - 1;
      const end = closeParen(rest, open);
      if (end < 0) continue;
      const args = rest.slice(open, end);
      const trusted = QUOTE_FN_RE.test(callee) || (CLAUSE_FN_RE.test(callee) && !INPUT_RE.test(args));
      if (!trusted) continue;
      rest = rest.slice(0, m.index) + ' ' + rest.slice(end);
      removed = true;
      hit = true;
      break;
    }
    if (!hit) break;
  }
  return { rest, removed };
}

function initializers(source: string, name: string): string[] {
  const out: string[] = [];
  const re = new RegExp(`(?:\\b(?:const|let|var)\\s+|(?<![\\w$.]))${escapeRe(name)}\\s*(?::[^=\\n]{1,60})?=(?![=>])\\s*([^\\n]{0,300})`, 'g');
  for (const m of source.matchAll(re)) out.push(m[1]!);
  return out;
}

/** The name is declared as a number (`limit: number`, `const n: number`). */
function declaredNumber(source: string, name: string): boolean {
  return new RegExp(`(?<![\\w$.])${escapeRe(name)}\\s*\\??:\\s*number\\b`).test(source);
}

function trustedVar(source: string, name: string, depth: number): boolean {
  if (depth > 3) return false;
  if (declaredNumber(source, name)) return true;
  const inits = initializers(source, name);
  if (inits.length === 0) return false;
  return inits.every((init) => {
    if (INPUT_RE.test(init)) return false;
    return trustedExpr(source, init, depth + 1);
  });
}

/** An expression built only from quoting-helper calls, trusted variables, numbers and literals, with at least one quoting call or trusted variable. */
function trustedExpr(source: string, expr: string, depth: number): boolean {
  const { rest, removed } = stripTrustedCalls(expr);
  // `cols && cols.length ? cols.map((c) => quote(c)).join(', ') : '*'`: the names only steer which quoted value comes out
  if (removed && depth > 0 && !/\+|\$\{/.test(rest) && /\.map\s*\(/.test(rest)) return true;
  // literals inside what is left (strings, templates) are code text; template holes are examined below
  const holes: string[] = [];
  const noStr = rest
    .replace(/\$\{([^{}]*)\}/g, (_m, h: string) => {
      holes.push(h);
      return ' ';
    })
    .replace(/'[^'\n]*'|"[^"\n]*"|`[^`\n]*`/g, ' ');
  const idents = [...(noStr + ' ' + holes.join(' ')).matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)(?![\w$]*\s*:(?!:))/g)].map((m) => m[1]!);
  let sawTrusted = removed;
  for (const id of idents) {
    if (WORDS.has(id)) continue;
    // method names after a dot were excluded by the lookbehind; an arrow parameter or the argument of a removed call is gone or local
    if (trustedVar(source, id, depth) || isLiteralBacked(source, id)) {
      sawTrusted = true;
      continue;
    }
    // a bare arrow parameter (`(c) => ...`) only feeds a trusted call that was already removed
    if (new RegExp(`\\(\\s*${escapeRe(id)}\\s*\\)\\s*=>|(?<![\\w$.])${escapeRe(id)}\\s*=>`).test(expr) && removed) continue;
    return false;
  }
  return sawTrusted || /^\s*\d+\s*$/.test(expr);
}

/** A `${}` hole that is one call to a hashing function (arguments may hold one level of calls or quotes, no `+`). */
const HASH_HOLE_RE = /\$\{\s*(?:[\w$]+\.)*(?:md5|sha1|sha256|sha512|hmac|hash|hashPassword)\s*\((?:[^(){}+`]|\([^(){}+`]*\))*\)\s*\}/g;

/** `Number(x)` / `parseInt(x)` / `Math.*` around a value is a number. */
const NUMERIC_CALL_RE = /^(?:Number|parseInt|parseFloat|Math\.\w+|BigInt)\s*\(/;

/** Every `${}` hole on the line is a quoted / numeric / trusted-builder value, and the line has no request read or concatenation. */
export function allSqlHolesTrusted(source: string, rawLine: string): boolean {
  // `'${security.hash(req.body.password)}'`: a digest is hex text, whatever went in.
  // values handed over in `bind` / `replacements` are parameters, not part of the text
  const line = rawLine.replace(HASH_HOLE_RE, '${Number(0)}').replace(/\b(?:bind|replacements)\s*:\s*(?:\[[^\]`]*\]|\{[^{}`]*\})/g, '');
  if (INPUT_RE.test(line) && /\b(?:req|request|ctx|event)\.|searchParams|formData/.test(line)) return false;
  if (/\+\s*["'`]|["'`]\s*\+/.test(line)) return false;
  const holes = interpolationsOf(line);
  if (holes.length === 0) return false;
  let anyTrusted = false;
  for (const h of holes) {
    const t = h.trim();
    if (NUMERIC_CALL_RE.test(t) || (/^[A-Za-z_$][\w$]*$/.test(t) && declaredNumber(source, t))) {
      anyTrusted = true;
      continue;
    }
    if (trustedExpr(source, t, 0)) {
      anyTrusted = true;
      continue;
    }
    if (/^[A-Za-z_$][\w$]*(?:\.[\w$]+)*$/.test(t) && isLiteralBacked(source, t)) continue;
    return false;
  }
  return anyTrusted;
}

/**
 * A pure SQL builder: the statement is returned (not executed here), the file is not an HTTP handler, and every hole that is not
 * a quoted value is a plain parameter or field name. The caller decides what goes in; the risk is hardening-level, not a visible flaw.
 */
export function isReturnedSqlBuilder(source: string, line: string): boolean {
  if (!/^\s*return\b/.test(line)) return false;
  if (/\b(?:req|request|ctx|event)\.|searchParams|formData|\.query\s*\(|\.execute\s*\(|\.raw\s*\(/.test(line)) return false;
  if (/\b(?:req|res|NextRequest|Request)\b\s*[:,)]/.test(source) && /\b(?:app|router)\.(?:get|post|put|delete|patch)\s*\(|export\s+async\s+function\s+(?:GET|POST|PUT|DELETE|PATCH)\b/.test(source)) return false;
  return true;
}

/** `process.env.X`, optionally with a literal fallback: set by whoever deploys the app, not by a visitor. */
const ENV_READ_RE = /^process\.env\.[A-Za-z_]\w*(?:\s*(?:\|\||\?\?)\s*(?:'[^'\n]*'|"[^"\n]*"))?$/;
const DB_RECEIVER_RE = /\b(?:db|database|sqlite\w*|conn(?:ection)?|pool|re|regex\w*|pattern)\s*\.\s*exec\s*\(/i;

/** Every `${}` hole of the command is the process's own environment or a file-level constant (no input a visitor controls). */
export function allHolesEnvOrConstant(source: string, line: string): boolean {
  const holes = interpolationsOf(line);
  if (holes.length === 0) return false;
  return holes.every((h) => {
    if (ENV_READ_RE.test(h)) return true;
    if (/^[A-Za-z_$][\w$]*$/.test(h)) {
      if (isLiteralBacked(source, h)) return true;
      const inits = initializers(source, h);
      return inits.length > 0 && inits.every((i) => ENV_READ_RE.test(i.replace(/[;,]\s*$/, '').trim()));
    }
    return false;
  });
}

/** `${shellQuote(x)}`, `${quote(x)}`, `${shellEscape(x)}`: the value is escaped for a POSIX shell before it is placed in the command. */
const SHELL_QUOTE_HOLE_RE = /^(?:[\w$.]+\.)?(?:shellQuote|shellescape|shellEscape|escapeShell\w*|quoteShell\w*|shQuote|shquote|shlexQuote|quote)\s*\(/;

/** Every `${}` hole of the command is shell-quoted (or a constant / env value): the command cannot be extended by the value. */
export function allHolesShellQuoted(source: string, line: string): boolean {
  const holes = interpolationsOf(line);
  if (holes.length === 0) return false;
  let quoted = false;
  for (const h of holes) {
    if (SHELL_QUOTE_HOLE_RE.test(h) && h.trim().endsWith(')')) quoted = true;
    else if (/^(?:'[^']*'|"[^"]*"|\d+)$/.test(h.trim()) || ENV_READ_RE.test(h) || (/^[A-Za-z_$][\w$]*$/.test(h) && isLiteralBacked(source, h))) continue;
    else return false;
  }
  return quoted;
}

/** `db.exec(`...`)` / `regex.exec(`...`)`: a database handle or a RegExp, not child_process. */
export function isNonShellExec(line: string, source: string): boolean {
  return DB_RECEIVER_RE.test(line) && !/\bchild_process\b|\bshelljs\b|\bexeca\b/.test(source);
}
