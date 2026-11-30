/**
 * command-injection (CWE-78), taint-based: a request-derived string reaches a shell. Covers what the line rule cannot see:
 * `promisify(exec)` / `util.promisify(child_process.exec)` wrappers (`execAsync`, `execP`, ...), string concatenation, a variable
 * built earlier, same-file helper functions that run their argument through exec, `spawn / execFile` with `shell: true`, and
 * `execFile('sh', ['-c', cmd])`. Safe: execFile / spawn with an argument array and no shell, shell-escaped values, allowlisted values.
 */
import type { Finding } from '../../types';
import { webFinding } from '../web/common';
import { collectImports, isJsPath, isTainted, lineOf, parseCached, scopeChain, snippet, unwrap, walk, chainOf, calleeName, type N } from '../web/taint';
import { hasValueGuard } from './common';
import { isScriptPath } from '../../utils/pathContext';

const CP_MODULES = /^(?:node:)?child_process$/;
const SHELL_LIB = /^(?:shelljs|execa|shell-exec|exec-sh|node-cmd|cross-spawn|zx)$/;

const DESCRIPTION =
  'A value from the request is placed into a command line that runs in a shell. An attacker can append ; or && or $( ) to run any command on your server with the permissions of your app: read secrets, install malware, or take the machine over.';
const RECOMMENDATION =
  'Do not build shell strings from input. Use execFile / spawn with an argument array and no shell (execFile("ping", ["-c", "1", host])), validate values against an allowlist or strict pattern first, and never pass shell: true with user data.';

const ROOT_SCRIPT_RE = /^[\w.-]+\.(?:mjs|cjs)$|(?:^|\/)(?:\.github|ci|tools|tooling|release|bin)\/[^]*\.(?:mjs|cjs|js)$/;

function finding(file: string, line: number, evidence: string): Finding {
  return webFinding({
    rule: 'command-injection',
    title: 'Shell command built from request data (command injection)',
    severity: isScriptPath(file) || ROOT_SCRIPT_RE.test(file) ? 'warning' : 'critical',
    file,
    line,
    description: DESCRIPTION,
    recommendation: RECOMMENDATION,
    cwe: 'CWE-78',
    owasp: 'A05:2025',
    evidence,
  });
}

const PREFILTER = /\b(?:exec|execSync|execa|execaCommand|spawn|spawnSync|execFile|execFileSync|child_process|shelljs|promisify)\b/;

function isPromisifyOf(init: N, imports: Map<string, { module: string; imported: string }>, execNames: Set<string>): boolean {
  const x = unwrap(init);
  if (!x || (x.type !== 'CallExpression' && x.type !== 'OptionalCallExpression')) return false;
  const c = chainOf(x.callee);
  if (!c || c[c.length - 1] !== 'promisify') return false;
  const arg = x.arguments[0] ? unwrap(x.arguments[0]) : null;
  if (!arg) return false;
  // promisify(require('child_process').exec)
  if (arg.type === 'MemberExpression' && !arg.computed && arg.property.name === 'exec') {
    const o = unwrap(arg.object);
    if (o.type === 'CallExpression' && o.callee.type === 'Identifier' && o.callee.name === 'require' && o.arguments[0] && CP_MODULES.test(String(o.arguments[0].value ?? ''))) return true;
  }
  const ch = chainOf(arg);
  if (!ch) return false;
  const last = ch[ch.length - 1]!;
  if (last !== 'exec') return false;
  if (ch.length === 1) {
    const info = imports.get(ch[0]!);
    return (!!info && CP_MODULES.test(info.module)) || execNames.has(ch[0]!) || !info;
  }
  const info = imports.get(ch[0]!);
  return (!!info && CP_MODULES.test(info.module)) || /^(?:child_process|cp|childProcess)$/.test(ch[0]!);
}

interface Sinks {
  /** Local names that run their first argument in a shell (exec, execSync, promisified wrappers). */
  shellFns: Set<string>;
  /** `ns.exec`-style namespaces (child_process, cp, shelljs). */
  namespaces: Set<string>;
  /** Same-file helpers whose first parameter reaches a shell sink: name -> parameter index 0. */
  helpers: Set<string>;
}

function collectSinks(ast: N, imports: Map<string, { module: string; imported: string }>): Sinks {
  const shellFns = new Set<string>();
  const namespaces = new Set<string>();
  for (const [name, info] of imports) {
    if (CP_MODULES.test(info.module)) {
      if (info.imported === 'exec' || info.imported === 'execSync') shellFns.add(name);
      else if (info.imported === 'default') namespaces.add(name);
    } else if (/^(?:shelljs|shell-exec|exec-sh|node-cmd)$/.test(info.module)) {
      if (info.imported === 'default') namespaces.add(name);
      else if (info.imported === 'exec') shellFns.add(name);
    } else if (info.module === 'execa' && /^(?:execaCommand|execaCommandSync)$/.test(info.imported)) shellFns.add(name);
  }
  walk(ast.program, (n) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init && isPromisifyOf(n.init, imports, shellFns)) shellFns.add(n.id.name);
  });
  const helpers = new Set<string>();
  return { shellFns, namespaces, helpers };
}

/** The shell-string argument of a call, or null when the call is not a shell sink. */
function shellArg(call: N, sinks: Sinks): N | null {
  const callee = unwrap(call.callee);
  const args: N[] = call.arguments;
  if (args.length === 0) return null;
  if (callee.type === 'Identifier') {
    if (sinks.shellFns.has(callee.name) || sinks.helpers.has(callee.name)) return args[0];
    return null;
  }
  if (callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') {
    const method = calleeName(call);
    const base = chainOf(callee.object);
    if (!method || !base) return null;
    const root = base[0]!;
    const viaNs = sinks.namespaces.has(root) || /^(?:child_process|cp|childProcess|shell|shelljs)$/.test(root);
    if (viaNs && base.length === 1 && (method === 'exec' || method === 'execSync')) return args[0];
    if (root === 'util' && false) return null;
    return null;
  }
  return null;
}

/** spawn / execFile with `shell: true`, or an explicit shell binary with -c. */
function spawnShellArg(call: N, imports: Map<string, { module: string; imported: string }>): N | null {
  const callee = unwrap(call.callee);
  let name: string | null = null;
  if (callee.type === 'Identifier') {
    const info = imports.get(callee.name);
    if (info && CP_MODULES.test(info.module)) name = info.imported;
  } else if (callee.type === 'MemberExpression') {
    const base = chainOf(callee.object);
    if (base && base.length === 1 && (CP_MODULES.test(imports.get(base[0]!)?.module ?? '') || /^(?:child_process|cp)$/.test(base[0]!))) name = calleeName(call);
  }
  if (!name || !/^(?:spawn|spawnSync|execFile|execFileSync)$/.test(name)) return null;
  const args: N[] = call.arguments;
  const first = args[0] ? unwrap(args[0]) : null;
  if (!first) return null;
  const shellOpt = args.some((a) => {
    const o = unwrap(a);
    return o.type === 'ObjectExpression' && o.properties.some((p: N) => p.type === 'ObjectProperty' && (p.key.name === 'shell' || p.key.value === 'shell') && p.value.type === 'BooleanLiteral' && p.value.value === true);
  });
  if (shellOpt) return first;
  // sh -c <cmd>
  const lit = first.type === 'StringLiteral' ? first.value : '';
  if (/^(?:\/bin\/)?(?:ba|z|da)?sh$|^cmd(?:\.exe)?$/.test(lit) && args[1]) {
    const arr = unwrap(args[1]);
    if (arr.type === 'ArrayExpression' && arr.elements.length >= 2) {
      const flag = arr.elements[0] ? unwrap(arr.elements[0]) : null;
      if (flag && flag.type === 'StringLiteral' && /^(?:-c|\/c)$/.test(flag.value)) return arr.elements[1];
    }
  }
  return null;
}

export function commandInjectionJs(relPath: string, source: string): Finding[] {
  if (!isJsPath(relPath) || !PREFILTER.test(source)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const imports = collectImports(ast);
  const sinks = collectSinks(ast, imports);
  // same-file helpers: function run(cmd) { return execAsync(cmd) } / const run = (cmd) => exec(`... ${cmd}`)
  walk(ast.program, (n, ancestors) => {
    if (n.type !== 'CallExpression') return;
    const a = shellArg(n, sinks);
    if (!a) return;
    for (let i = ancestors.length - 1; i >= 0; i--) {
      const f = ancestors[i];
      if (f.type !== 'FunctionDeclaration' && f.type !== 'ArrowFunctionExpression' && f.type !== 'FunctionExpression') continue;
      const p0 = f.params[0];
      if (!p0 || p0.type !== 'Identifier') continue;
      const names = new Set<string>([p0.name]);
      const mentions = (x: N): boolean => {
        const ux = unwrap(x);
        if (!ux) return false;
        if (ux.type === 'Identifier') return names.has(ux.name);
        if (ux.type === 'TemplateLiteral') return ux.expressions.some(mentions);
        if (ux.type === 'BinaryExpression') return mentions(ux.left) || mentions(ux.right);
        return false;
      };
      if (!mentions(a)) continue;
      if (f.type === 'FunctionDeclaration' && f.id) sinks.helpers.add(f.id.name);
      else {
        const parent = ancestors[i - 1];
        if (parent && parent.type === 'VariableDeclarator' && parent.id.type === 'Identifier') sinks.helpers.add(parent.id.name);
      }
      return;
    }
  });
  const out: Finding[] = [];
  const seen = new Set<number>();
  walk(ast.program, (n, ancestors) => {
    if (n.type !== 'CallExpression' && n.type !== 'OptionalCallExpression') return;
    const arg = shellArg(n, sinks) ?? spawnShellArg(n, imports);
    if (!arg) return;
    const chain = scopeChain(ancestors, ast);
    // the helper's own body is judged at its call sites, where the request value is visible
    if (!isTainted(arg, chain)) return;
    // exec(`... ${x}`) written directly is the line rule's finding (same rule id, same line)
    if (unwrap(arg).type === 'TemplateLiteral' && unwrap(arg).expressions.length > 0 && unwrap(n.callee).type === 'Identifier' && /^(?:exec|execSync|spawnSync)$/.test(unwrap(n.callee).name)) return;
    if (hasValueGuard(n, [arg], ancestors, ast)) return;
    const line = lineOf(n);
    if (seen.has(line)) return;
    seen.add(line);
    out.push(finding(relPath, line, snippet(source, n)));
  });
  return out;
}
