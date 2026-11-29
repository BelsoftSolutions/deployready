/**
 * jwt-decode-as-auth (CWE-347): a token is only decoded (signature not checked) and the result is used for an
 * authorization decision: assigned to req.user, compared to roles, used as a user id in a query, or returned from an
 * auth-like function, with no verify call in the same function. Decoding for display (reading `exp` in the browser) is fine.
 */
import { hasLeadingDirective } from '../../utils/directive';
import type { Finding } from '../../types';
import { webFinding } from './common';
import { calleeName, chainOf, collectImports, fnName, isFunctionNode, isJsPath, leafChains, lineOf, parseCached, snippet, unwrap, walk, walkShallow, type N } from './taint';

const AUTH_FIELD = /^(?:role|roles|isAdmin|is_admin|admin|permissions?|scopes?|scope|sub|userId|user_id|uid|id|_id|email|username|groups?|tenant\w*|org\w*|data|user)$/i;
const AUTH_FN_NAME = /(?:auth|verify|getUser|currentUser|current_user|middleware|session|requireUser|whoami|getMe|checkToken|isAdmin|identity|principal|loadUser)/i;
const QUERY_CALL = /(?:find|get|fetch|load|query|select|delete|update|remove|insert|where|lookup|exec|raw|has|can)/i;
const AUTH_TARGET = /^(?:req|request|res\.locals|ctx\.state|ctx|context|c\.var|session|locals|event\.locals|app\.locals)\b.*\b(?:user|auth|claims|identity|principal|userId|currentUser|session|tokenData)\b/i;
const CLIENT_IMPORT = /^(?:@angular\/|react|react-dom|vue|svelte|solid-js|preact|@ionic|expo|react-native)/;

function isDecodeCall(n: N, imports: ReturnType<typeof collectImports>): boolean {
  if (n.type !== 'CallExpression') return false;
  const callee = unwrap(n.callee);
  if (callee.type === 'Identifier') {
    const info = imports.get(callee.name);
    if (/^(?:jwtDecode|jwt_decode|decodeJwt|jwtDecoder)$/.test(callee.name)) return true;
    return !!info && info.imported === 'decode' && /^(?:jsonwebtoken|jsonwebtoken-esm|jws|jwt-simple|njwt)$/.test(info.module);
  }
  if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier') {
    const root = chainOf(callee.object)?.[0];
    const m = callee.property.name;
    if (m === 'decodeJwt' && root) return true;
    if (m === 'decode' && root) {
      const info = imports.get(root);
      if (info && /^(?:jsonwebtoken|jsonwebtoken-esm|jwt-simple|njwt|jose)$/.test(info.module)) return true;
      return !info && /^(?:jwt|jsonwebtoken|JWT)$/.test(root);
    }
  }
  return false;
}

function hasVerify(fn: N): boolean {
  let found = false;
  walk(fn, (n) => {
    if (found) return false;
    if (n.type === 'CallExpression') {
      const name = calleeName(n) ?? '';
      if (/verify|jwtVerify|expressjwt|expressJwt|authenticate|passport|checkJwt|requireAuth|validateToken|validateJwt/i.test(name)) found = true;
      // jwt.verify / jwt.verifyAsync via a chain
      const callee = unwrap(n.callee);
      const ch = callee.type === 'MemberExpression' ? chainOf(callee) : null;
      if (ch && ch.some((p) => /^(?:verify|jwtVerify|verifySync)$/.test(p))) found = true;
    }
    return undefined;
  });
  return found;
}

export function jwtJs(relPath: string, source: string): Finding[] {
  if (!isJsPath(relPath)) return [];
  if (!/jwt|jsonwebtoken|jose|decode/i.test(source) || !/decode/i.test(source)) return [];
  if (hasLeadingDirective(source, 'use client')) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const imports = collectImports(ast);
  for (const info of imports.values()) if (CLIENT_IMPORT.test(info.module)) return []; // browser code: decoding is for display
  const out: Finding[] = [];
  const seen = new Set<number>();
  walk(ast.program, (n, ancestors) => {
    if (!isDecodeCall(n, imports)) return;
    // innermost function containing the decode call
    let fnIndex = -1;
    for (let i = ancestors.length - 1; i >= 0; i--) if (isFunctionNode(ancestors[i])) { fnIndex = i; break; }
    if (fnIndex < 0) return;
    const fn = ancestors[fnIndex];
    // any verify in this function or an enclosing one
    for (let i = fnIndex; i >= 0; i--) if (isFunctionNode(ancestors[i]) && hasVerify(ancestors[i])) return;
    const usage = findAuthUse(n, ancestors, fn, fnIndex);
    if (!usage) return;
    const line = lineOf(n);
    if (seen.has(line)) return;
    seen.add(line);
    out.push(
      webFinding({
        rule: 'jwt-decode-as-auth',
        title: 'JWT is decoded but never verified before it is trusted',
        severity: 'critical',
        file: relPath,
        line,
        description: `The token payload is read without checking its signature and then used for ${usage}. Decoding does not prove the token was issued by you: anyone can forge a token with any user id or role and be treated as that user.`,
        recommendation: 'Verify the token before using any claim: jwt.verify(token, secret, { algorithms: ["HS256"] }) or jose jwtVerify(token, key). Use decode only for display, never for access decisions.',
        cwe: 'CWE-347',
        owasp: 'A07:2025',
        evidence: snippet(source, n),
      }),
    );
  });
  return out;
}

/** How the decoded value is used for authorization inside the function, or null when it is not. */
function findAuthUse(decode: N, ancestors: N[], fn: N, fnIndex: number): string | null {
  // names bound to the decoded value (const d = jwt.decode(t); const { sub } = jwtDecode(t))
  const names = new Set<string>();
  const parent = ancestors[ancestors.length - 1];
  let direct: N | null = decode;
  const up = (node: N): N => {
    // climb through `a ? decode : null`, `decode || {}`, `as X`
    let cur = node;
    for (let i = ancestors.length - 1; i > fnIndex; i--) {
      const p = ancestors[i];
      if (p.type === 'ConditionalExpression' || p.type === 'LogicalExpression' || p.type === 'TSAsExpression' || p.type === 'TSNonNullExpression' || p.type === 'ParenthesizedExpression' || p.type === 'AwaitExpression') cur = p;
      else break;
    }
    return cur;
  };
  direct = up(decode);
  const holder = ancestors[ancestors.findIndex((a) => a === direct) - 1] ?? parent;
  void holder;
  // the closest statement-level parent of the (climbed) expression
  const idx = ancestors.length - 1;
  let p = ancestors[idx];
  let k = idx;
  while (p && (p.type === 'ConditionalExpression' || p.type === 'LogicalExpression' || p.type === 'TSAsExpression' || p.type === 'TSNonNullExpression' || p.type === 'ParenthesizedExpression' || p.type === 'AwaitExpression')) {
    k--;
    p = ancestors[k];
  }
  const collectNames = (pat: N): void => {
    if (!pat) return;
    if (pat.type === 'Identifier') names.add(pat.name);
    else if (pat.type === 'ObjectPattern') for (const pr of pat.properties) collectNames(pr.type === 'RestElement' ? pr.argument : pr.value);
    else if (pat.type === 'ArrayPattern') for (const e of pat.elements) collectNames(e);
    else if (pat.type === 'AssignmentPattern') collectNames(pat.left);
  };
  if (p?.type === 'VariableDeclarator') collectNames(p.id);
  else if (p?.type === 'AssignmentExpression') {
    if (p.left.type === 'Identifier') names.add(p.left.name);
    else {
      const t = chainOf(p.left)?.join('.');
      if (t && AUTH_TARGET.test(t)) return `the request identity (${t})`;
    }
  }
  // propagate: const user = decoded.data
  walkShallow(fn.body, (n) => {
    if (n.type === 'VariableDeclarator' && n.init) {
      if (leafChains(n.init).some((l) => names.has(l.split('.')[0]!))) collectNames(n.id);
    }
  });
  const name = fnName(fn, ancestors.slice(0, fnIndex)) ?? '';
  const refs = (node: N): boolean => leafChains(node).some((l) => names.has(l.split('.')[0]!));
  const directReturn = (ret: N): boolean => (ret && unwrap(ret) === unwrap(decode)) || (ret && refs(ret)) || (!!ret && (function containsDecode(x: N): boolean { let f = false; walk(x, (c) => { if (c === decode) f = true; return f ? false : undefined; }); return f; })(ret));

  let found: string | null = null;
  const reasonIf = (r: string): void => {
    if (!found) found = r;
  };
  // arrow function with an expression body
  if (fn.body.type !== 'BlockStatement' && directReturn(fn.body) && AUTH_FN_NAME.test(name)) reasonIf(`the return value of ${name}()`);
  walk(fn.body, (n, anc) => {
    if (found) return false;
    if (n !== fn.body && isFunctionNode(n) && n !== fn) return undefined;
    if (n.type === 'AssignmentExpression') {
      const t = chainOf(n.left)?.join('.');
      if (t && AUTH_TARGET.test(t) && (refs(n.right) || containsNode(n.right, decode))) reasonIf(`the request identity (${t})`);
    } else if (n.type === 'ReturnStatement' && n.argument && directReturn(n.argument) && AUTH_FN_NAME.test(name)) {
      reasonIf(`the return value of ${name}()`);
    } else if (n.type === 'BinaryExpression' && /^(?:===|==|!==|!=)$/.test(n.operator)) {
      for (const side of [n.left, n.right]) {
        for (const l of leafChains(side)) {
          const parts = l.split('.');
          if (names.has(parts[0]!) && parts.length > 1 && AUTH_FIELD.test(parts[parts.length - 1]!) && !/^(?:header|exp|iat|nbf)$/i.test(parts[1]!)) reasonIf(`a role or identity check (${l})`);
        }
      }
    } else if (n.type === 'CallExpression') {
      const cname = calleeName(n) ?? '';
      const callee = unwrap(n.callee);
      if (QUERY_CALL.test(cname) && callee.type === 'MemberExpression' && n.arguments.some((a: N) => refs(a) && argUsesIdentity(a, names))) reasonIf(`a lookup of whose data to return (${cname})`);
    } else if ((n.type === 'IfStatement' || n.type === 'ConditionalExpression') && n.test) {
      for (const l of leafChains(n.test)) {
        const parts = l.split('.');
        if (names.has(parts[0]!) && parts.length > 1 && /^(?:role|roles|isAdmin|is_admin|admin|permissions?|scopes?)$/i.test(parts[parts.length - 1]!)) reasonIf(`a role check (${l})`);
      }
    }
    void anc;
    return undefined;
  });
  return found;
}

function containsNode(root: N, target: N): boolean {
  let f = false;
  walk(root, (c) => {
    if (c === target) f = true;
    return f ? false : undefined;
  });
  return f;
}

function argUsesIdentity(arg: N, names: Set<string>): boolean {
  return leafChains(arg).some((l) => {
    const parts = l.split('.');
    if (!names.has(parts[0]!)) return false;
    if (parts.length === 1) return true; // the whole decoded value, or a destructured sub / userId
    return AUTH_FIELD.test(parts[parts.length - 1]!) && !/^(?:header|exp|iat|nbf)$/i.test(parts[1]!);
  });
}
