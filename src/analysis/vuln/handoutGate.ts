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
import { comparesSecretEnv } from './secretCompare';
import { isNonProdPath } from '../../secrets/precision';

const FN_RE = /(?:^|\/)supabase\/functions\/([^/]+)\/(?!.*__tests__)[^/]+\.(?:[cm]?[jt]sx?)$/;
const ENV_CALL_RE = /(?:Deno\.env\.get|Bun\.env\.get)\s*\(\s*['"`]([A-Za-z0-9_]+)['"`]\s*\)|process\.env\.([A-Za-z0-9_]+)/g;
const SECRET_NAME_RE = /secret|token|key|password|passwd|credential|private/i;
const PUBLIC_NAME_RE = /public|publishable|anon|mapbox|maps|sentry|dsn|posthog|analytics|site_?key|client_?id|app_?id|url|host|endpoint|region|vapid_?public|firebase_?api/i;
/** Env names that hold a database connection string / URL with credentials: a secret even though the name ends in URL. */
const DB_URL_ENV_RE = /^(?:(?:SUPABASE_)?DB_URL|DATABASE_URL|DIRECT_URL|SUPABASE_DB_URL|POSTGRES_URL\w*|POSTGRESQL_URL|PG_URL|MONGO\w*_(?:URL|URI)|MYSQL_URL|REDIS_URL)$|CONNECTION_STRING|(?:^|_)DB_(?:URL|URI|DSN)$/i;
export const ADMIN_GATE_RE = /\bis_?admin\b|\bisAdmin\b|has_?role|\brole\s*(?:===?|!==?|<>)\s*['"`](?:admin|owner|super)|['"`]admin['"`]\s*\)?\s*\.?\s*(?:includes|has)|requireAdmin|assertAdmin|app_metadata\??\.\s*role|user_roles|\bprofiles?\b[\s\S]{0,80}\brole\b/i;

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
/** Identifiers a provider's checkout hands to every browser; the matching `..._KEY_SECRET` stays secret. */
const PUBLIC_ID_ENV_RE = /^RAZORPAY_(?:\w+_)?KEY_ID$/;

function secretEnvs(source: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const m of source.matchAll(ENV_CALL_RE)) {
    const env = m[1] ?? m[2]!;
    if (!DB_URL_ENV_RE.test(env) && (!SECRET_NAME_RE.test(env) || PUBLIC_NAME_RE.test(env) || PUBLIC_ID_ENV_RE.test(env))) continue;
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

const KEY_CONST_NAME_RE = /key|secret|token|pass|code|auth|access/i;

/**
 * The request is compared with a key that is written in the source (`const ACCESS_KEY = 'abc...'; if (key !== ACCESS_KEY) return 401`, or against a literal
 * list of keys). Anyone who can read the repository has it, so it is not a caller check: it must not stop a secret-handout finding.
 */
export function comparesHardcodedKey(source: string): boolean {
  const names: string[] = [];
  for (const m of source.matchAll(/\b(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(['"`])([^'"`$\n]{8,})\2/g)) {
    if (KEY_CONST_NAME_RE.test(m[1]!) && !/\s/.test(m[3]!) && !/^https?:\/\//.test(m[3]!)) names.push(m[1]!);
  }
  for (const n of names) {
    if (new RegExp(`[!=]=(?:=)?\\s*(?:\`Bearer\\s*\\\${\\s*)?${n}\\b|\\b${n}\\s*[!=]=(?:=)?\\s*[\\w.]|\\[[^\\]]*\\b${n}\\b[^\\]]*\\]\\.includes\\(`).test(source)) return true;
  }
  // inline literal or a literal list of keys
  if (/(?:headers\.get\([^)]*\)|\b\w*(?:key|token|secret|auth|bearer)\w*)\s*[!=]=(?:=)?\s*(?:`Bearer\s*)?(['"`])[^'"`$\s]{8,}\1/i.test(source)) return true;
  if (/\[\s*(?:['"`][^'"`\s]{8,}['"`]\s*,?\s*)+\]\.includes\s*\(\s*\w*(?:key|token|secret|auth|bearer|header)\w*/i.test(source)) return true;
  return false;
}

export function secretHandout(relPath: string, source: string): Finding[] {
  const m = FN_RE.exec(relPath);
  if (!m || m[1]!.startsWith('_') || !isJsPath(relPath)) return [];
  if (!/\bDeno\.serve\b|\bserve\s*\(|export\s+default/.test(source)) return [];
  const envs = secretEnvs(source);
  const ENV_DUMP_RE = /Deno\.env\.toObject\s*\(|(?:Bun|process)\.env(?![\w.[])/;
  if (envs.size === 0 && !ENV_DUMP_RE.test(source)) return [];
  const g = detectGuards(source);
  // A webhook signature, a shared-secret compare or an admin-only gate means the caller is trusted with the value.
  // A key that is written in the source itself is not a secret (the repository is public or shared): it does not count as a gate.
  const staticKey = comparesHardcodedKey(source) && !comparesSecretEnv(source);
  if (g.signature || (g.secretCompare && !staticKey) || ADMIN_GATE_RE.test(source)) return [];
  const responseRe = /\b(?:new\s+Response|Response\.json|\.json|jsonResponse|respond|ok)\s*\(/g;
  for (const r of source.matchAll(responseRe)) {
    const open = r.index! + r[0].length - 1;
    // Values that go to an upstream API inside the response expression (`new Response(await fetch(url, { headers: { Authorization: key } }))`) are not handed out.
    const strip = (t: string): string => t.replace(/\bfetch\s*\(/g, (x) => 'f' + 'x'.repeat(x.length - 2) + '(').replace(/(?:headers|Authorization|apikey|x-api-key)\s*:/gi, 'h:');
    // `Boolean(Deno.env.get('X'))`, `!!process.env.X`, `typeof ...` and `X ? 'set' : 'missing'` say whether it is configured, not what it is
    const rawArgs = strip(balanced(source, open)).replace(/Boolean\(\s*(?:(?:Deno|Bun)\.env\.get\s*\([^)]*\)|process\.env\.\w+)\s*\)|!!\s*(?:(?:Deno|Bun)\.env\.get\s*\([^)]*\)|process\.env\.\w+)|typeof\s+\S+|(?:(?:Deno|Bun)\.env\.get\s*\([^)]*\)|process\.env\.\w+)\s*(?:\?[^.]|[!=]==?\s*(?:undefined|null))/g, ' ');
    // Names inside string literals (error text like "X_API_KEY not configured") are not values
    const args = strip(blankStrings(balanced(source, open)));
    // The whole environment in the response (`Response.json(Deno.env.toObject())`): every secret the function can read.
    if (ENV_DUMP_RE.test(args) && !/Object\.keys\s*\(\s*(?:Deno|process|Bun)\.env/.test(args)) envs.set('the whole environment', []);
    for (const [env, vars] of envs) {
      if (env === 'the whole environment' && !ENV_DUMP_RE.test(args)) continue;
      const direct = new RegExp(`(?:Deno\\.env\\.get|Bun\\.env\\.get)\\s*\\(\\s*['"\`]${env}['"\`]\\s*\\)|process\\.env\\.${env}\\b`).test(rawArgs);
      // `Boolean(key)`, `!!key`, `key ? 'set' : 'missing'`, `key.length` say whether it is configured, not what it is
      const shown = (v: string): string => args.replace(new RegExp(`Boolean\\(\\s*${v}\\s*\\)|!!\\s*${v}\\b|\\b${v}\\s*\\?[^.]|typeof\\s+${v}\\b|\\b${v}\\s*[!=]==?\\s*(?:undefined|null)|\\b${v}\\.length`, 'g'), ' ');
      const viaVar = vars.some((v) => new RegExp(`(?<![\\w$.])${v}(?![\\w$])(?!\\s*\\()`).test(shown(v)) && !new RegExp(`\\$\\{\\s*${v}\\s*\\}`).test(args) && !new RegExp(`['"\`]\\s*\\+\\s*${v}`).test(args));
      const dump = env === 'the whole environment';
      if (!direct && !viaVar && !dump) continue;
      const line = source.slice(0, r.index!).split('\n').length;
      const anon = !g.user;
      const gateText = staticKey ? 'The only check is a static access key written in the function source, which anyone who can read the repository (or a past copy of it) has, so it is not a caller check.' : anon ? 'The function does not check the caller, so every visitor can read it.' : 'The function only checks that the caller is signed in, and anyone can sign up, so every account holder can read it.';
      return [
        webFinding({
          rule: 'secret-handout',
          title: `Edge Function "${m[1]}" returns ${dump ? 'its whole environment (every server secret)' : `the server secret ${env}`} to its caller`,
          severity: 'critical',
          file: relPath,
          line,
          description:
            `The response of /functions/v1/${m[1]} contains ${dump ? 'every environment variable the function can read, including its server-side secrets' : `the value of ${env}, a server-side secret`}. ${gateText} ` +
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
const ADMIN_SECRET_NAME_RE = /^admin[_-]?(?:key|secret|token|code|pass|pw)$|^ADMIN(?:KEY|SECRET|TOKEN|CODE)$|^(?:\w+[_.])?(?:ADMIN|MASTER|SUPER)[_.](?:KEY|SECRET|TOKEN|CODE|PASS\w*|PW)$|^(?:admin|master)(?:Key|Secret|Token|Code|Pass\w*|Pw)$/;
/** A route path (`/auth/change-password`) or a lower-case word identifier (`reset-password`, `change_password`): a name, not a password. */
const ROUTE_OR_NAME_RE = /^\/[\w\-./:[\]]*$|^[a-z]+(?:[-_.][a-z]+)+$/;
const PLACEHOLDER_PW_RE = /^(?:your|enter|type|input|replace|change)[-_ ]|^<.*>$|^[.*•]+$/i;
const WEAK_WORDS_RE = /^(?:password|text|hidden|number|submit|none|true|false|admin|user|email|code|pin)$/i;

function nameOf(n: N): string | null {
  const x = unwrap(n);
  if (x.type === 'Identifier') return x.name;
  if ((x.type === 'MemberExpression' || x.type === 'OptionalMemberExpression') && !x.computed && x.property.type === 'Identifier') return x.property.name;
  return null;
}

/**
 * A literal that could plausibly be a shared secret: 8+ characters, or 6+ mixing letters with digits / symbols. A short plain word (`head`, `tail`, `center`)
 * compared with a variable named pin / code is a mode or layout switch, not a password (the hardcoded-OTP rule covers the real bypass).
 */
function secretLookingLiteral(v: string): boolean {
  return v.length >= 8 || (v.length >= 6 && /[A-Za-z]/.test(v) && /[\d\W_]/.test(v)) || (v.length >= 4 && /\d/.test(v) && /[A-Za-z]/.test(v) && /[^\w\s]/.test(v));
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
  const addConst = (name: string, v: N, line: number): void => {
    const labelLike = /(?:label|text|placeholder|hint|title|msg|message|error|prompt|header|button|btn|caption|tooltip|description|desc|i18n|translation)$/i.test(name) || /\s/.test(v.type === 'StringLiteral' ? v.value : '');
    const commented = /^\s*(?:\/\/|\*|\/\*|#)/.test(source.split('\n')[line - 1] ?? '');
    if (v.type === 'StringLiteral' && !labelLike && !commented && v.value.length >= 4 && (!/(?:^|[_.])(?:pin|code|otp)$|(?:Pin|Code|Otp)$/i.test(name) || secretLookingLiteral(v.value)) && (PW_NAME_RE.test(name) || ADMIN_SECRET_NAME_RE.test(name)) && !/^(?:password|secret|changeme|your[-_ ].*|x+|\*+)$/i.test(v.value) && !/\s{2,}|^\w+(?:\s\w+){3,}$/.test(v.value) && !PLACEHOLDER_PW_RE.test(v.value) && !ROUTE_OR_NAME_RE.test(v.value)) {
      consts.set(name, { line, len: v.value.length });
    }
  };
  walk(ast.program, (n) => {
    // `const ADMIN = { username: 'boss', password: '...' }`: the property is the constant (`ADMIN.password`).
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init && unwrap(n.init).type === 'ObjectExpression') {
      for (const pr of (unwrap(n.init) as { properties: N[] }).properties) {
        const key = pr.type === 'ObjectProperty' && !pr.computed ? (pr.key.type === 'Identifier' ? pr.key.name : pr.key.type === 'StringLiteral' ? pr.key.value : null) : null;
        if (key) addConst(`${n.id.name}.${key}`, unwrap(pr.value), pr.loc.start.line);
      }
    }
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init) {
      let v = unwrap(n.init);
      // `process.env.X || 'fallback'`: the fallback literal is shipped (and used whenever the variable is unset).
      if (v.type === 'LogicalExpression' && (v.operator === '||' || v.operator === '??') && /\benv\b/.test(source.slice(v.left.start ?? 0, v.left.end ?? 0))) v = unwrap(v.right);
      addConst(n.id.name, v, n.loc.start.line);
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
      const xName = x.type === 'Identifier' ? x.name : (x.type === 'MemberExpression' || x.type === 'OptionalMemberExpression') && unwrap(x.object).type === 'Identifier' ? `${(unwrap(x.object) as { name: string }).name}.${x.computed ? (x.property.type === 'StringLiteral' ? x.property.value : '') : x.property.type === 'Identifier' ? x.property.name : ''}` : '';
      if (xName !== '' && consts.has(xName) && y.type !== 'StringLiteral' && y.type !== 'NumericLiteral' && !(y.type === 'Identifier' && consts.has(y.name))) {
        const c = consts.get(xName)!;
        report(c.line, (lines[c.line - 1] ?? '').trim().replace(/(['"`])(?:\\.|(?!\1).)*\1/g, "'«REDACTED»'").slice(0, 120), edge ? 'an Edge Function' : 'browser code');
        return;
      }
      if (x.type === 'StringLiteral' && x.value.length >= 4 && secretLookingLiteral(x.value) && !WEAK_WORDS_RE.test(x.value) && !/\s/.test(x.value)) {
        const nm = nameOf(y);
        if (nm && /^(?:password|passwd|pwd|pw|pass|passcode|passphrase|pin|\w*Password|\w*_password|\w*Pw|\w*Pass|entered\w*Password|\w*Passcode)$/i.test(nm) && (INPUT_NAME_RE.test(nm) || (/^(?:pw|pass|\w*Pw|\w*Pass)$/i.test(nm) && /\d|[^A-Za-z]/.test(x.value)))) {
          const line = n.loc.start.line;
          report(line, (lines[line - 1] ?? '').trim().replace(/(['"`])(?:\\.|(?!\1).)*\1/g, "'«REDACTED»'").slice(0, 120), edge ? 'an Edge Function' : 'browser code');
          return;
        }
      }
    }
  });
  return out;
}
