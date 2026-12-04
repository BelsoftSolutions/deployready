/**
 * auth-bypass-hardcoded-code (CWE-798 / CWE-287): an auth / verify / login / OTP handler compares a request-supplied code, OTP, PIN or phone number
 * with a string literal (or a list of literals) and, in the same function, creates a user, signs a token or mints a session / magic link through the
 * service role or a signing key. Whoever reads the repository (or the bundle) types the literal and is signed in as the identity they name.
 * Proof by construction: both halves (literal comparison on a request value, session creation in the same function) are present. The literal is never printed.
 */
import type { Finding } from '../../types';
import { webFinding } from '../web/common';
import { enclosingFunction, isJsPath, isTainted, lineOf, parseCached, scopeChain, unwrap, walk, type N } from '../web/taint';
import { SERVICE_RE } from './edgeAuth';
import { isNonProdPath } from '../../secrets/precision';

const AUTH_PATH_RE = /(?:^|[/_.-])(?:auth\w*|verify\w*|login\w*|log-?in|sign-?in\w*|signin\w*|otp\w*|sms\w*|phone\w*|passwordless|magic\w*|session\w*|code\w*|confirm\w*|pin\w*)(?:$|[/_.-])/i;
const CODE_NAME_RE = /^(?:\w*[_.])?(?:code|otp|pin|passcode|token|phone|phone_?number|mobile|msisdn|verification\w*|sms\w*|\w+(?:Code|Otp|Pin|Phone|Token))$|^(?:code|otp|pin|passcode|phone|mobile)\w*$/i;
/** Creating a user or minting a session / token / sign-in link. */
const ADMIN_MINT_RE = /\.auth\.admin\.(?:generateLink|createUser|updateUserById|createSession)\s*\(|\bgenerateLink\s*\(|\bcreateSession\s*\(|\bsignInWithPassword\s*\(|\bsignInWithOtp\s*\(/;
const SIGN_MINT_RE = /\bnew\s+SignJWT\b|\bjwt\.sign\s*\(|\bsignJWT\s*\(|\bsign(?:Access|Session|Auth)?Token\s*\(|\b(?:create|issue|generate)(?:Session|Access|Auth)?Token\s*\(|\bcreateSession\s*\(|\bcreateCustomToken\s*\(/;
const DEV_ONLY_RE = /\bNODE_ENV\b|\bDENO_ENV\b|import\.meta\.env\.(?:DEV|MODE)\b|\bisDev(?:elopment)?\b/;

function redact(line: string): string {
  return line.trim().replace(/(['"`])(?:\\.|(?!\1).)*\1/g, "'«REDACTED»'").slice(0, 120);
}

function nameOf(n: N): string | null {
  const x = unwrap(n);
  if (x.type === 'Identifier') return x.name;
  if ((x.type === 'MemberExpression' || x.type === 'OptionalMemberExpression') && !x.computed && x.property.type === 'Identifier') return x.property.name;
  return null;
}

const isLiteral = (n: N): boolean => {
  const x = unwrap(n);
  return (x.type === 'StringLiteral' && x.value.length >= 3) || (x.type === 'NumericLiteral' && String(x.value).length >= 4) || (x.type === 'TemplateLiteral' && x.expressions.length === 0 && (x.quasis[0]?.value?.cooked ?? '').length >= 3);
};

export function hardcodedCodeBypass(relPath: string, source: string): Finding[] {
  if (!isJsPath(relPath) || isNonProdPath(relPath)) return [];
  if (!/\b(?:code|otp|pin|passcode|phone|mobile|token|sms)\b/i.test(source) || !(ADMIN_MINT_RE.test(source) || SIGN_MINT_RE.test(source))) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const pathIsAuth = AUTH_PATH_RE.test(relPath.replace(/\\/g, '/'));
  const service = SERVICE_RE.test(source);
  const out: Finding[] = [];
  const seenFns = new Set<N>();
  const lines = source.split('\n');
  walk(ast.program, (n, ancestors) => {
    let value: N | null = null;
    if (n.type === 'BinaryExpression' && /^[!=]==?$/.test(n.operator)) {
      const [a, b] = [unwrap(n.left), unwrap(n.right)];
      if (isLiteral(b) && !isLiteral(a)) value = a;
      else if (isLiteral(a) && !isLiteral(b)) value = b;
    } else if (n.type === 'CallExpression' && n.arguments.length >= 1) {
      // ['123456', '000000'].includes(code)
      const callee = unwrap(n.callee);
      const list = callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier' && callee.property.name === 'includes' ? unwrap(callee.object) : null;
      if (list && list.type === 'ArrayExpression' && list.elements.length > 0 && list.elements.every((e: N) => e && isLiteral(e))) value = n.arguments[0];
    }
    if (!value) return;
    const nm = nameOf(value);
    if (!nm || !CODE_NAME_RE.test(nm)) return;
    const fn = enclosingFunction(ancestors);
    if (!fn || seenFns.has(fn)) return;
    const chain = scopeChain(ancestors, ast);
    if (!isTainted(value, chain)) return;
    const text = source.slice(fn.start ?? 0, fn.end ?? 0);
    const fnName = fn.id?.name ?? '';
    // Only the unmistakable shape: the function is an auth / verify / login / OTP handler and it creates or signs the identity.
    const mints = (service && ADMIN_MINT_RE.test(text)) || SIGN_MINT_RE.test(text);
    if (!mints) return;
    if (!(pathIsAuth || AUTH_PATH_RE.test(fnName) || /otp|verify|login|sign-?in|passwordless/i.test(fnName))) return;
    if (DEV_ONLY_RE.test(text)) return;
    seenFns.add(fn);
    const line = lineOf(n);
    out.push(
      webFinding({
        rule: 'auth-bypass-hardcoded-code',
        title: 'Hardcoded code / phone bypass signs the caller in',
        severity: 'critical',
        file: relPath,
        line,
        description:
          `A ${nm} taken from the request is compared with a literal written in ${relPath}, and the same function then creates a user, signs a token or mints a session link. ` +
          'Anyone who reads the repository (or the bundle) sends that value and is signed in as the identity they name; the literal cannot be rotated without a deploy and is the same for everyone. The value is not printed here.',
        recommendation:
          'Remove the literal. Verify the code against a stored, single-use, expiring value (or let the auth provider verify the OTP, e.g. supabase.auth.verifyOtp), rate limit attempts, and only then create the session. For demo or test logins use a separate environment, never a branch of the production handler.',
        cwe: 'CWE-798',
        owasp: 'A07:2025',
        evidence: redact(lines[line - 1] ?? ''),
      }),
    );
  });
  return out;
}
