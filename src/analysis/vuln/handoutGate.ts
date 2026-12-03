/**
 * Two proof-based checks on code that hands a credential to the caller or lets a hardcoded one in:
 *  - secret-handout: a Supabase Edge Function puts a server-side secret (an `OPENAI_API_KEY`-style env value) into its response. Whoever may call it
 *    (any visitor, or any signed-in user: sign-up is open) receives the key. Not reported when an admin / signature / shared-secret gate is present.
 *  - hardcoded-secret (password gate): `const ADMIN_PASSWORD = '...'` compared with what the visitor typed, in browser code or an edge function. The
 *    literal ships to every visitor (or sits in the repo) and is the only thing standing between them and the page or action. Values are never printed.
 */
import type { Finding } from '../../types';
import { webFinding } from '../web/common';
import { isJsPath, parseCached, unwrap, walk, type N } from '../web/taint';
import { detectGuards } from './edgeAuth';
import { isNonProdPath } from '../../secrets/precision';

const FN_RE = /(?:^|\/)supabase\/functions\/([^/]+)\/(?!.*__tests__)[^/]+\.(?:[cm]?[jt]sx?)$/;
const ENV_CALL_RE = /(?:Deno\.env\.get|Bun\.env\.get)\s*\(\s*['"`]([A-Za-z0-9_]+)['"`]\s*\)|process\.env\.([A-Za-z0-9_]+)/g;
const SECRET_NAME_RE = /secret|token|key|password|passwd|credential|private/i;
const PUBLIC_NAME_RE = /public|publishable|anon|mapbox|maps|sentry|dsn|posthog|analytics|site_?key|client_?id|app_?id|url|host|endpoint|region|vapid_?public|firebase_?api/i;
const ADMIN_GATE_RE = /\bis_?admin\b|\bisAdmin\b|has_?role|\brole\s*(?:===?|!==?|<>)\s*['"`](?:admin|owner|super)|['"`]admin['"`]\s*\)?\s*\.?\s*(?:includes|has)|requireAdmin|assertAdmin|app_metadata\??\.\s*role|user_roles|\bprofiles?\b[\s\S]{0,80}\brole\b/i;

function balanced(source: string, open: number): string {
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    const ch = source[i];
    if (ch === '(') depth++;
    else if (ch === ')' && --depth === 0) return source.slice(open, i + 1);
  }
  return source.slice(open, open + 600);
}

/** Env names holding a server-side secret that the source reads, with the local variables they are stored in. */
function secretEnvs(source: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const m of source.matchAll(ENV_CALL_RE)) {
    const env = m[1] ?? m[2]!;
    if (!SECRET_NAME_RE.test(env) || PUBLIC_NAME_RE.test(env)) continue;
    const vars = out.get(env) ?? [];
    const lineStart = source.lastIndexOf('\n', m.index!) + 1;
    const before = source.slice(lineStart, m.index!);
    const v = /(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:\(?\s*)?$/.exec(before);
    if (v) vars.push(v[1]!);
    out.set(env, vars);
  }
  return out;
}

/** Blank the text inside string literals (and the static parts of template literals) so an env NAME in an error message never counts as the value. `${...}` expressions are kept. */
function blankStrings(src: string): string {
  let out = '';
  let i = 0;
  const n = src.length;
  while (i < n) {
    const ch = src[i]!;
    if (ch === '"' || ch === "'") {
      out += ch;
      i++;
      while (i < n && src[i] !== ch && src[i] !== '\n') {
        if (src[i] === '\\') i++;
        i++;
      }
      out += ch;
      i++;
    } else if (ch === '`') {
      out += ch;
      i++;
      while (i < n && src[i] !== '`') {
        if (src[i] === '\\') {
          i += 2;
          continue;
        }
        if (src[i] === '$' && src[i + 1] === '{') {
          let depth = 0;
          let j = i + 1;
          for (; j < n; j++) {
            if (src[j] === '{') depth++;
            else if (src[j] === '}' && --depth === 0) break;
          }
          out += src.slice(i, j + 1);
          i = j + 1;
          continue;
        }
        i++;
      }
      out += '`';
      i++;
    } else {
      out += ch;
      i++;
    }
  }
  return out;
}

export function secretHandout(relPath: string, source: string): Finding[] {
  const m = FN_RE.exec(relPath);
  if (!m || m[1]!.startsWith('_') || !isJsPath(relPath)) return [];
  if (!/\bDeno\.serve\b|\bserve\s*\(|export\s+default/.test(source)) return [];
  const envs = secretEnvs(source);
  if (envs.size === 0) return [];
  const g = detectGuards(source);
  // A webhook signature, a shared-secret compare or an admin-only gate means the caller is trusted with the value.
  if (g.signature || g.secretCompare || ADMIN_GATE_RE.test(source)) return [];
  const responseRe = /\b(?:new\s+Response|Response\.json|\.json|jsonResponse|respond|ok)\s*\(/g;
  for (const r of source.matchAll(responseRe)) {
    const open = r.index! + r[0].length - 1;
    // Values that go to an upstream API inside the response expression (`new Response(await fetch(url, { headers: { Authorization: key } }))`) are not handed out.
    const strip = (t: string): string => t.replace(/\bfetch\s*\(/g, (x) => 'f' + 'x'.repeat(x.length - 2) + '(').replace(/(?:headers|Authorization|apikey|x-api-key)\s*:/gi, 'h:');
    const rawArgs = strip(balanced(source, open));
    // Names inside string literals (error text like "X_API_KEY not configured") are not values
    const args = strip(blankStrings(balanced(source, open)));
    for (const [env, vars] of envs) {
      const direct = new RegExp(`(?:Deno\\.env\\.get|Bun\\.env\\.get)\\s*\\(\\s*['"\`]${env}['"\`]\\s*\\)|process\\.env\\.${env}\\b`).test(rawArgs);
      // `Boolean(key)`, `!!key`, `key ? 'set' : 'missing'`, `key.length` say whether it is configured, not what it is
      const shown = (v: string): string => args.replace(new RegExp(`Boolean\\(\\s*${v}\\s*\\)|!!\\s*${v}\\b|\\b${v}\\s*\\?[^.]|typeof\\s+${v}\\b|\\b${v}\\s*[!=]==?\\s*(?:undefined|null)|\\b${v}\\.length`, 'g'), ' ');
      const viaVar = vars.some((v) => new RegExp(`(?<![\\w$.])${v}(?![\\w$])(?!\\s*\\()`).test(shown(v)) && !new RegExp(`\\$\\{\\s*${v}\\s*\\}`).test(args) && !new RegExp(`['"\`]\\s*\\+\\s*${v}`).test(args));
      if (!direct && !viaVar) continue;
      const line = source.slice(0, r.index!).split('\n').length;
      const anon = !g.user;
      return [
        webFinding({
          rule: 'secret-handout',
          title: `Edge Function "${m[1]}" returns the server secret ${env} to its caller`,
          severity: 'critical',
          file: relPath,
          line,
          description:
            `The response of /functions/v1/${m[1]} contains the value of ${env}, a server-side secret. ${anon ? 'The function does not check the caller, so every visitor can read it.' : 'The function only checks that the caller is signed in, and anyone can sign up, so every account holder can read it.'} ` +
            'They can then use your key directly, outside your app and without your limits, and you pay for it or lose the account behind it.',
          recommendation:
            'Never return an app-level key to the browser. Make the upstream call inside the function and return only the result, or mint a short-lived, narrowly scoped token for that one user. Rotate the key that was exposed.',
          cwe: 'CWE-200',
          owasp: 'A02:2025',
          evidence: source.slice(r.index!, r.index! + 100).split('\n')[0]!.trim().replace(new RegExp(env, 'g'), 'ENV'),
        }),
      ];
    }
  }
  return [];
}

const PW_NAME_RE = /(?:^|_)(?:password|passwd|pass|passphrase|passcode|pwd|pin|access_?code|secret_?code)(?:$|_)|(?:Password|Passwd|Passphrase|Passcode|Pwd|Pin|AccessCode)(?:$|[A-Z_])|^(?:pass|pwd|pin)$/i;
const INPUT_NAME_RE = /^(?:\w*[_.])?(?:password|passwd|pwd|passcode|passphrase|pin|code|input|value|entered\w*|typed\w*|attempt\w*|guess\w*)\w*$/i;
const WEAK_WORDS_RE = /^(?:password|text|hidden|number|submit|none|true|false|admin|user|email|code|pin)$/i;

function nameOf(n: N): string | null {
  const x = unwrap(n);
  if (x.type === 'Identifier') return x.name;
  if ((x.type === 'MemberExpression' || x.type === 'OptionalMemberExpression') && !x.computed && x.property.type === 'Identifier') return x.property.name;
  return null;
}

/** A hardcoded password / passcode compared with what the visitor entered, in browser code or an Edge Function. */
export function passwordGate(relPath: string, source: string): Finding[] {
  if (!isJsPath(relPath) || isNonProdPath(relPath)) return [];
  const edge = FN_RE.test(relPath);
  const client = /\buseState\b|\blocalStorage\b|\bsessionStorage\b|\bdocument\.|\bwindow\.|['"]use client['"]|from\s+['"]react['"]|\.getElementById\b/.test(source);
  if (!edge && !client) return [];
  if (!/[!=]==?/.test(source) || !/['"`]/.test(source)) return [];
  const ast = parseCached(relPath, source);
  if (!ast) return [];
  const consts = new Map<string, { line: number; len: number }>();
  walk(ast.program, (n) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init) {
      const v = unwrap(n.init);
      const labelLike = /(?:label|text|placeholder|hint|title|msg|message|error|prompt|header|button|btn|caption|tooltip|description|desc|i18n|translation)$/i.test(n.id.name) || /\s/.test(v.type === 'StringLiteral' ? v.value : '');
      const commented = /^\s*(?:\/\/|\*|\/\*|#)/.test(source.split('\n')[n.loc.start.line - 1] ?? '');
      if (v.type === 'StringLiteral' && !labelLike && !commented && v.value.length >= 4 && PW_NAME_RE.test(n.id.name) && !/^(?:password|secret|changeme|your[-_ ].*|x+|\*+)$/i.test(v.value) && !/\s{2,}|^\w+(?:\s\w+){3,}$/.test(v.value)) {
        consts.set(n.id.name, { line: n.loc.start.line, len: v.value.length });
      }
    }
  });
  const out: Finding[] = [];
  const seen = new Set<number>();
  const report = (line: number, evidence: string, where: string): void => {
    if (seen.has(line)) return;
    seen.add(line);
    out.push(
      webFinding({
        rule: 'hardcoded-secret',
        title: `Hardcoded password checked in ${where}`,
        severity: 'critical',
        file: relPath,
        line,
        description:
          `A literal password / passcode is written into ${relPath} and compared with what the visitor typed. ${edge ? 'Anyone who can read the repository has it, and the function accepts it from anyone on the internet.' : 'The literal is shipped in the browser bundle, so every visitor can read it in the developer tools and open the page it protects.'} ` +
          'A shared password in source is not access control: it cannot be rotated without a deploy and it is the same for everyone.',
        recommendation:
          'Move the check to the server: verify a per-user session (Supabase Auth, NextAuth), or compare against a secret held in an environment variable on the server side (never in client code), and rotate the password that was exposed.',
        cwe: 'CWE-798',
        owasp: 'A07:2025',
        evidence,
      }),
    );
  };
  const lines = source.split('\n');
  walk(ast.program, (n) => {
    if (n.type !== 'BinaryExpression' || !/^[!=]==?$/.test(n.operator)) return;
    const [a, b] = [unwrap(n.left), unwrap(n.right)];
    for (const [x, y] of [[a, b], [b, a]] as [N, N][]) {
      if (x.type === 'Identifier' && consts.has(x.name) && y.type !== 'StringLiteral' && y.type !== 'NumericLiteral' && !(y.type === 'Identifier' && consts.has(y.name))) {
        const c = consts.get(x.name)!;
        report(c.line, (lines[c.line - 1] ?? '').trim().replace(/(['"`])[^'"`]*\1/, "'«REDACTED»'").slice(0, 120), edge ? 'an Edge Function' : 'browser code');
        return;
      }
      if (x.type === 'StringLiteral' && x.value.length >= 4 && !WEAK_WORDS_RE.test(x.value) && !/\s/.test(x.value)) {
        const nm = nameOf(y);
        if (nm && /^(?:password|passwd|pwd|passcode|passphrase|pin|\w*Password|\w*_password|entered\w*Password|\w*Passcode)$/i.test(nm) && INPUT_NAME_RE.test(nm)) {
          const line = n.loc.start.line;
          report(line, (lines[line - 1] ?? '').trim().replace(/(['"`])[^'"`]*\1/, "'«REDACTED»'").slice(0, 120), edge ? 'an Edge Function' : 'browser code');
          return;
        }
      }
    }
  });
  return out;
}
