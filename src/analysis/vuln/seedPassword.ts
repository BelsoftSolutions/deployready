/**
 * seed-account-password (CWE-798): a seed / demo / bootstrap function or script that creates accounts (an admin among them) with a password
 * written in the source. Whoever can read the repository knows the password, and it stays valid on every deployment that ran the seed.
 * In a Supabase Edge Function (reachable over HTTP) the seed gate does not undo that, so it is critical; in a script it is a warning.
 * Passwords read from the environment, generated at run time or obvious placeholders are fine. Values are never printed.
 */
import type { Finding } from '../../types';
import { webFinding } from '../web/common';
import { isJsPath } from '../web/taint';

const FN_RE = /(?:^|\/)supabase\/functions\/([^/]+)\/(?!.*__tests__)[^/]+\.(?:[cm]?[jt]sx?)$/;
const SEEDISH_RE = /seed|demo|bootstrap|sample[-_]?(?:data|accounts?|users?)|init[-_]?(?:admin|users?|db)|create[-_]?(?:admin|demo|test)[-_]?(?:accounts?|users?)?|setup[-_]?(?:admin|accounts?|users?)/i;
const CREATE_ACCOUNT_RE = /\bauth\.admin\.createUser\s*\(|\.admin\.createUser\s*\(|\bcreateUser\s*\(|\bsignUp\s*\(|\bUser\.create(?:One)?\s*\(|\.users?\.create\w*\s*\(|\bregisterUser\s*\(|\bcreate_(?:super)?user\s*\(|\bcreateAccount\s*\(|\.insert\s*\(\s*(?:\[\s*)?\{[^}]*\bpassword/i;
const PASSWORD_PROP_RE = /\b(?:password|passwd|pwd)["']?\s*[:=]\s*(['"`])([^'"`\n$\\]{6,})\1/gi;
const PASSWORD_CONST_RE = /\b(?:const|let|var)\s+(\w*(?:PASSWORD|PASSWD|PWD|Password|Passwd|Pwd)\w*)\s*(?::[^=\n]+)?=\s*(['"`])([^'"`\n$\\]{6,})\2/g;
const PLACEHOLDER_RE = /^(?:password|passw0rd|changeme|change[-_ ]?me|your[-_ ].*|<.*>|x{4,}|\*{4,}|\.{3,}|todo|tbd|secret|example.*|placeholder.*|replace[-_ ].*)$/i;

function line(source: string, index: number): number {
  return source.slice(0, index).split('\n').length;
}

export function seedAccountPassword(relPath: string, source: string): Finding[] {
  const isJs = isJsPath(relPath);
  if (!isJs && !/\.py$/i.test(relPath)) return [];
  const fn = FN_RE.exec(relPath);
  if (!SEEDISH_RE.test(relPath) && !(fn && SEEDISH_RE.test(fn[1]!))) return [];
  if (!CREATE_ACCOUNT_RE.test(source) || !/admin|owner|super_?user|staff/i.test(source)) return [];
  let hit: { index: number; value: string } | null = null;
  for (const re of [PASSWORD_PROP_RE, PASSWORD_CONST_RE]) {
    re.lastIndex = 0;
    for (const m of source.matchAll(re)) {
      const value = (m[3] ?? m[2])!;
      if (PLACEHOLDER_RE.test(value) || /\s/.test(value) || /^[A-Z][A-Z0-9_]+$/.test(value)) continue; // an env-var name or a sentence, not a password
      const lineText = source.slice(source.lastIndexOf('\n', m.index!) + 1, source.indexOf('\n', m.index!) < 0 ? undefined : source.indexOf('\n', m.index!));
      if (/^\s*(?:\/\/|#|\*)/.test(lineText)) continue;
      if (!hit || m.index! < hit.index) hit = { index: m.index!, value };
    }
  }
  if (!hit) return [];
  const http = !!fn && /\bDeno\.serve\b|\bserve\s*\(|export\s+default/.test(source);
  const l = line(source, hit.index);
  const shown = source.split('\n')[l - 1]!.trim().replace(/(['"`])[^'"`]*\1\s*[,;]?\s*$/, "'«REDACTED»'").replace(/(password|passwd|pwd)(["']?\s*[:=]\s*)(['"`])[^'"`]*\3/i, "$1$2'«REDACTED»'").slice(0, 120);
  return [
    webFinding({
      rule: 'seed-account-password',
      title: http ? `Edge Function "${fn![1]}" creates accounts (an admin among them) with passwords written in its source` : 'Seed script creates accounts (an admin among them) with passwords written in its source',
      severity: http ? 'critical' : 'warning',
      file: relPath,
      line: l,
      description:
        `${relPath} creates user accounts, including an admin, with a fixed password that is written in the code. Anyone who can read the repository knows it, and the account keeps that password on every deployment where the seed ran. ` +
        (http ? 'The seed is an HTTP-reachable Edge Function, so a seed-secret gate does not help once the passwords are public: whoever has the repository can sign in as the admin of any deployment that ran it.' : 'Run against a real database, the account is an admin login anyone can guess from the repository.'),
      recommendation:
        'Generate the password at run time (crypto.randomUUID() / a random string printed once to the console) or read it from an environment variable, never commit it; delete the seed function from deployed projects, and change the password of any admin account that was created with the fixed one.',
      cwe: 'CWE-798',
      owasp: 'A07:2025',
      evidence: shown,
    }),
  ];
}
