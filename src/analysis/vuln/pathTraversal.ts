/**
 * path-traversal (CWE-22): a user-controlled path (query / params / body, `searchParams`, a form-data value or an uploaded file's
 * name) reaches a file-system sink (fs read / write / stream, res.sendFile / download, Deno / Bun file APIs, Python open() /
 * send_file()) with no containment check. Safe: path.basename(), a `startsWith(base)` / relative() check on the resolved path,
 * an allowlist, a `{ root }` option on sendFile, werkzeug secure_filename, send_from_directory.
 */
import type { Finding } from '../../types';
import { webFinding, pyCode } from '../web/common';
import { collectImports, isJsPath, isTainted, lineOf, parseCached, scopeChain, snippet, unwrap, walk, chainOf, calleeName, type N } from '../web/taint';
import { findPyFunctions, pyTaintedNames, mentionsName, pyGuard } from '../web/pyTaint';
import { splitArgs } from '../web/ssrf';
import { hasValueGuard } from './common';

const FS_MODULES = /^(?:node:)?(?:fs|fs\/promises|fs-extra|graceful-fs)$/;
const FS_FUNCS = new Set([
  'readFile', 'readFileSync', 'createReadStream', 'writeFile', 'writeFileSync', 'appendFile', 'appendFileSync', 'createWriteStream',
  'unlink', 'unlinkSync', 'readdir', 'readdirSync', 'stat', 'statSync', 'lstat', 'rm', 'rmSync', 'rmdir', 'copyFile', 'copyFileSync',
  'rename', 'renameSync', 'open', 'openSync', 'opendir', 'access', 'readlink', 'outputFile', 'readJson', 'readJsonSync', 'writeJson', 'remove', 'pathExists',
]);
const SEND_METHODS = new Set(['sendFile', 'download', 'sendfile']);
const SEND_OBJECTS = /^(?:res|response|reply|_res|ctx|c)$/;
const DENO_FUNCS = new Set(['readFile', 'readTextFile', 'readFileSync', 'readTextFileSync', 'open', 'openSync', 'writeFile', 'writeTextFile', 'remove', 'readDir']);

const DESCRIPTION =
  'A file path comes from the request and is used to read or write a file with no check that it stays inside the intended folder. An attacker can send ../ sequences (or an absolute path) to read secrets such as .env or private keys, or to overwrite files on the server.';
const RECOMMENDATION =
  'Never use a request value as a path. Take path.basename() of the file name, join it to a fixed base directory, then confirm the resolved path starts with that base (path.resolve(base, name).startsWith(base + path.sep)) before reading or writing. Better: look the file up by an id in your database, or use res.sendFile(name, { root: base }).';

function finding(file: string, line: number, evidence: string): Finding {
  return webFinding({
    rule: 'path-traversal',
    title: 'Path traversal: a user-controlled path reaches a file operation',
    severity: 'critical',
    file,
    line,
    description: DESCRIPTION,
    recommendation: RECOMMENDATION,
    cwe: 'CWE-22',
    owasp: 'A01:2025',
    evidence,
  });
}

const PREFILTER = /\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|createWriteStream|unlink|readdir|stat|rm|rmSync|copyFile|rename|open|sendFile|download|sendfile|outputFile|readJson|readTextFile|opendir|remove)\b/;

/** Argument positions that hold a path for a recognised sink call, or null. */
function pathArgs(call: N, imports: Map<string, { module: string; imported: string }>): N[] | null {
  const callee = unwrap(call.callee);
  const args: N[] = call.arguments;
  if (args.length === 0) return null;
  if (callee.type === 'Identifier') {
    const info = imports.get(callee.name);
    if (info && FS_MODULES.test(info.module) && FS_FUNCS.has(info.imported)) return /^(?:copyFile|rename)/.test(info.imported) ? args.slice(0, 2) : [args[0]];
    return null;
  }
  if (callee.type !== 'MemberExpression' && callee.type !== 'OptionalMemberExpression') return null;
  const method = calleeName(call);
  const base = chainOf(callee.object);
  if (!method || !base) return null;
  const root = base[0]!;
  const full = base.join('.');
  if (root === 'Deno' && DENO_FUNCS.has(method) && base.length === 1) return [args[0]];
  if (root === 'Bun' && method === 'file' && base.length === 1) return [args[0]];
  if (SEND_METHODS.has(method) && (SEND_OBJECTS.test(root) || /\.(?:res|reply|response)$/.test(full) || /^(?:ctx|c)\./.test(full))) {
    const opt = args[1] ? unwrap(args[1]) : null;
    if (opt && opt.type === 'ObjectExpression' && opt.properties.some((p: N) => p.type === 'ObjectProperty' && (p.key.name === 'root' || p.key.value === 'root'))) return null;
    return [args[0]];
  }
  const info = imports.get(root);
  const viaImport = !!info && FS_MODULES.test(info.module);
  const viaName = !info && /^(?:fs|fsp|fse|fsPromises)$/.test(root);
  const viaPromises = viaImport && base.length === 2 && base[1] === 'promises';
  const viaPromisesName = !info && base.length === 2 && /^(?:fs|fse)$/.test(root) && base[1] === 'promises';
  if (!((viaImport && base.length === 1) || viaName && base.length === 1 || viaPromises || viaPromisesName)) return null;
  if (!FS_FUNCS.has(method)) return null;
  return /^(?:copyFile|rename)/.test(method) ? args.slice(0, 2) : [args[0]];
}

export function pathTraversalJs(relPath: string, source: string): Finding[] {
  if (!isJsPath(relPath) || !PREFILTER.test(source)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const imports = collectImports(ast);
  const out: Finding[] = [];
  const seen = new Set<number>();
  walk(ast.program, (n, ancestors) => {
    if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return;
    const args = pathArgs(n, imports);
    if (!args) return;
    const chain = scopeChain(ancestors, ast);
    const tainted = args.filter((a) => isTainted(a, chain));
    if (tainted.length === 0) return;
    if (hasValueGuard(n, tainted, ancestors, ast)) return;
    const line = lineOf(n);
    if (seen.has(line)) return;
    seen.add(line);
    out.push(finding(relPath, line, snippet(source, n)));
  });
  return out;
}

// ---------------------------------------------------------------------------------------------------------
// Python
// ---------------------------------------------------------------------------------------------------------

const PY_SINK = /(?<![\w.])open\s*\(|\bsend_file\s*\(|\bFileResponse\s*\(|\bos\.(?:remove|unlink|rmdir|listdir|rename)\s*\(|\bshutil\.(?:copy|copyfile|move|rmtree)\s*\(|\bPath\s*\([^)]*\)\s*\.(?:read_text|read_bytes|write_text|write_bytes|open|unlink)\s*\(/;
const PY_GUARD = /\bsecure_filename\s*\(|\bos\.path\.basename\s*\(|\bPurePath\s*\([^)]*\)\.name|\bPath\s*\([^)]*\)\.name\b|\bis_relative_to\s*\(|\bcommonpath\s*\(|\bcommonprefix\s*\(|\.startswith\s*\(|\.isalnum\s*\(|\.isalpha\s*\(|\bre\.(?:fullmatch|match)\s*\(|\bsafe_join\s*\(|\bsend_from_directory\s*\(|\bin\s+(?:ALLOWED|allowed|ALLOW)\w*/;

/** A call to something named like a validator earlier in the function (`_is_valid_name(x)`, `validate_path(x)`, `sanitize(x)`). */
const PY_VALIDATOR = /\b\w*(?:valid|safe|sanitiz|allowed|verify|check_path|within|contain|inside|under_dir|in_dir|jail|confine|resolve_under|is_subpath|is_child)\w*\s*\(/i;

/** Names of functions defined in this file whose body checks containment (`startswith(base)`, `is_relative_to`, `commonpath`, resolve + compare). */
function pyContainmentHelpers(lines: string[]): string[] {
  const out: string[] = [];
  for (const fn of findPyFunctions(lines)) {
    const body = lines.slice(fn.defLine, fn.endLine + 1).map(pyCode).join('\n');
    if (/\.startswith\s*\(|\bis_relative_to\s*\(|\bcommonpath\s*\(|\brelative_to\s*\(|\bcommonprefix\s*\(/.test(body) && /\bresolve\s*\(|realpath|abspath|\bbase|root|parent/i.test(body)) {
      const m = /def\s+(\w+)/.exec(lines[fn.defLine]!);
      if (m) out.push(m[1]!);
    }
  }
  return out;
}

function pyArgText(lines: string[], i: number, from: number): string {
  let text = '';
  let depth = 1;
  for (let k = i; k < lines.length && k < i + 6 && depth > 0; k++) {
    const code = pyCode(lines[k]!);
    const seg = k === i ? code.slice(from) : code;
    for (const ch of seg) {
      if (ch === '(') depth++;
      else if (ch === ')') {
        depth--;
        if (depth === 0) return text;
      }
      text += ch;
    }
    text += ' ';
  }
  return text;
}

export function pathTraversalPython(relPath: string, source: string, lines: string[]): Finding[] {
  if (!/\.py$/i.test(relPath) || !/\b(?:open|send_file|FileResponse|os\.remove|os\.unlink|shutil|Path)\b/.test(source)) return [];
  const out: Finding[] = [];
  const seen = new Set<number>();
  const helperRe = (() => {
    const hs = pyContainmentHelpers(lines);
    return hs.length ? new RegExp(`\\b(?:${hs.join('|')})\\s*\\(`) : null;
  })();
  for (const fn of findPyFunctions(lines)) {
    const names = pyTaintedNames(fn, lines);
    for (let i = fn.defLine + 1; i <= fn.endLine; i++) {
      const code = pyCode(lines[i]!);
      const m = PY_SINK.exec(code);
      if (!m) continue;
      const pathForm = /^Path\b/.test(m[0]);
      const arg = pathForm ? m[0] : pyArgText(lines, i, m.index + m[0].length);
      if (!arg.trim()) continue;
      const fromRequest = /\brequest\.(?:args|form|values|json|GET|POST|query_params|path_params|files)\b|\bget_json\s*\(/.test(arg);
      if (!fromRequest && !mentionsName(arg, names)) continue;
      // any visible check on the path earlier in the same function silences the finding
      const before = lines.slice(fn.defLine, i + 1).map(pyCode).join('\n');
      if (PY_GUARD.test(before) || PY_VALIDATOR.test(before) || (helperRe && helperRe.test(before))) continue;
      if (pyGuard(lines, fn, i, arg, names, 'request') !== 'none') continue;
      // `open(path, ...)` with a user value only in the mode / buffer arguments is not a path
      const first = splitArgs(arg)[0] ?? '';
      if (!pathForm && !fromRequest && !mentionsName(first, names)) continue;
      if (seen.has(i)) continue;
      seen.add(i);
      out.push(finding(relPath, i + 1, code.trim()));
    }
  }
  return out;
}
