/** Dangerous sinks (code, command, SQL, HTML, URL, file) and the tainted-argument test for them. */
import type { N } from './ast';
import { isMember, memberProp, objProp, propValue, rootName, unwrap } from './ast';
import type { Scope, Taint } from './taint';

export type SinkKind = 'code' | 'command' | 'sql' | 'html' | 'ssrf' | 'file';

export interface SinkHit {
  kind: SinkKind;
  label: string;
  node: N;
  /** Set when reached through a same-file helper (`runCommand(...)`). */
  via?: string;
  /** Union of the taint flags of the dangerous argument(s). */
  flags: number;
}

const CMD_FNS = /^(?:exec|execSync|spawn|spawnSync|execFile|execFileSync|execa|execaSync|execaCommand|execaCommandSync|fork|sh|shell|run)$/;
const FS_FNS = /^(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync|rename|renameSync|copyFile|copyFileSync|outputFile|outputFileSync|remove|truncate)$/;
const SQL_METHODS = /^(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe|queryRawUnsafe|unsafe)$/;
const SQL_WORDS = /\b(?:select|insert|update|delete|drop|alter|create|truncate|from|where)\b/i;
const HTTP_CLIENTS = new Set(['axios', 'got', 'ky', 'request', 'superagent', 'needle', 'undici', 'http', 'https', 'ofetch', '$fetch']);
const HTTP_METHODS = /^(?:get|post|put|patch|delete|request|head|fetch)$/;

export const guardWordRe = /allow|whitelist|safelist|trusted|permitted|sanitiz|confirm|approv|readonly|read_only|isSafe|validat|escape/i;

/** True when the URL's scheme/host (not just a path segment) comes from tainted data. */
function urlStartTainted(taint: Taint, arg: N, scope: Scope, wanted: number): number {
  const u = unwrap(arg);
  if (!u) return 0;
  if (u.type === 'TemplateLiteral') {
    const first = u.quasis[0]?.value?.cooked ?? '';
    return u.expressions.length > 0 && (first === '' || /^\s*(?:https?:)?\/\/$/.test(first)) ? taint.taintOf(u.expressions[0], scope) & wanted : 0;
  }
  if (u.type === 'BinaryExpression' && u.operator === '+') return urlStartTainted(taint, u.left, scope, wanted);
  if (u.type === 'StringLiteral') return 0;
  return taint.taintOf(u, scope) & wanted;
}

function isCmdCallee(taint: Taint, callee: N): boolean {
  if (callee.type === 'Identifier') return taint.info.cp.has(callee.name);
  if (isMember(callee)) {
    const root = rootName(callee);
    const m = memberProp(callee);
    return !!root && !!m && taint.info.cp.has(root) && CMD_FNS.test(m);
  }
  return false;
}

function isFsCallee(taint: Taint, callee: N): boolean {
  if (callee.type === 'Identifier') return taint.info.fsFns.has(callee.name) && FS_FNS.test(callee.name);
  if (isMember(callee)) {
    const root = rootName(callee);
    const m = memberProp(callee);
    return !!root && !!m && taint.info.fsNs.has(root) && FS_FNS.test(m);
  }
  return false;
}

/** Sinks at `node` whose dangerous argument carries any of the `wanted` taint flags. */
export function sinksAt(node: N, scope: Scope, taint: Taint, wanted: number): SinkHit[] {
  const hits: SinkHit[] = [];
  let acc = 0;
  const t = (arg: N | undefined): boolean => {
    if (!arg) return false;
    const f = taint.taintOf(arg, scope) & wanted;
    acc |= f;
    return f !== 0;
  };
  const urlT = (arg: N | undefined): boolean => {
    const f = arg ? urlStartTainted(taint, arg, scope, wanted) : 0;
    acc |= f;
    return f !== 0;
  };
  const push = (kind: SinkKind, label: string, via?: string): void => {
    hits.push({ kind, label, node, via, flags: acc });
    acc = 0;
  };

  if (node.type === 'JSXAttribute' && node.name?.name === 'dangerouslySetInnerHTML') {
    const v = node.value?.type === 'JSXExpressionContainer' ? unwrap(node.value.expression) : null;
    const html = v ? propValue(objProp(v, '__html')) : null;
    if (html && t(html)) push('html', 'dangerouslySetInnerHTML');
    return hits;
  }
  if (node.type === 'AssignmentExpression') {
    const left = unwrap(node.left);
    const p = isMember(left) ? memberProp(left) : null;
    if ((p === 'innerHTML' || p === 'outerHTML') && t(node.right)) push('html', `.${p} assignment`);
    return hits;
  }
  if (node.type === 'NewExpression') {
    const c = unwrap(node.callee);
    if (c?.type === 'Identifier' && c.name === 'Function' && node.arguments.length > 0 && t(node.arguments[node.arguments.length - 1])) push('code', 'new Function()');
    if (isMember(c) && memberProp(c) === 'Script' && taint.info.vm.has(rootName(c) ?? '') && t(node.arguments[0])) push('code', 'new vm.Script()');
    return hits;
  }
  if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return hits;

  const callee = unwrap(node.callee);
  if (!callee) return hits;
  const args: N[] = node.arguments;
  const method = isMember(callee) ? memberProp(callee) : callee.type === 'Identifier' ? callee.name : null;

  if (callee.type === 'Identifier') {
    if (callee.name === 'eval' && t(args[0])) push('code', 'eval()');
    else if (callee.name === 'Function' && args.length > 0 && t(args[args.length - 1])) push('code', 'Function()');
    else if ((callee.name === 'setTimeout' || callee.name === 'setInterval') && args[0] && unwrap(args[0]).type !== 'ArrowFunctionExpression' && unwrap(args[0]).type !== 'FunctionExpression' && unwrap(args[0]).type !== 'Identifier' && t(args[0])) push('code', `${callee.name}(string)`);
    else if (callee.name === 'fetch' && urlT(args[0])) push('ssrf', 'fetch(url)');
    else if (HTTP_CLIENTS.has(callee.name) && urlT(args[0])) push('ssrf', `${callee.name}(url)`);
    const s = taint.summaries.get(callee.name);
    if (s && hits.length === 0) {
      for (const [i, sink] of s.params) {
        if (t(args[i])) {
          push(sink.kind as SinkKind, sink.label, callee.name);
          break;
        }
      }
    }
  }
  if (isCmdCallee(taint, callee) && t(args[0])) push('command', `${method}()`);
  if (isFsCallee(taint, callee) && (t(args[0]) || (method && /^(?:rename|renameSync|copyFile|copyFileSync)$/.test(method) && t(args[1])))) push('file', `fs.${method}()`);
  if (isMember(callee) && method) {
    const root = rootName(callee) ?? '';
    if (taint.info.vm.has(root) && /^(?:runInContext|runInNewContext|runInThisContext|compileFunction)$/.test(method) && t(args[0])) push('code', `vm.${method}()`);
    if (method === 'insertAdjacentHTML' && t(args[1])) push('html', 'insertAdjacentHTML()');
    if (method === 'write' && root === 'document' && t(args[0])) push('html', 'document.write()');
    if (method === 'createContextualFragment' && t(args[0])) push('html', 'createContextualFragment()');
    if (HTTP_CLIENTS.has(root) && HTTP_METHODS.test(method) && urlT(args[0])) push('ssrf', `${root}.${method}(url)`);
    if (SQL_METHODS.test(method) && args[0]) {
      const a = unwrap(args[0]);
      const direct = a.type === 'Identifier' || isMember(a);
      const templ = (a.type === 'TemplateLiteral' || a.type === 'BinaryExpression') && SQL_WORDS.test(taint.src.slice(a.start, a.end));
      const rawFn = method === 'raw' || method === '$queryRawUnsafe' || method === '$executeRawUnsafe' || method === 'queryRawUnsafe' || method === 'unsafe';
      if ((direct || templ) && t(a) && (rawFn || method === 'query' || method === 'execute')) {
        // `sql.raw(x)` / `$queryRawUnsafe(x)` always; `.query(x)` / `.execute(x)` only when the whole statement is tainted
        // (a parameter array in args[1] is the safe form and is not looked at).
        push('sql', `${root ? root + '.' : ''}${method}()`);
      }
    }
  }
  return hits;
}
