/**
 * Post-pass over static findings: demote the ones whose own evidence says they are not what the rule assumes.
 * Pure over (findings, sources); the only I/O is reading a README for the "internal tool" signal.
 *  - a JWT whose decoded `exp` is in the past no longer authenticates anyone (committed DB dumps, old fixtures): info;
 *  - local-development credentials in container / compose / package files (`postgres:postgres@localhost`, user == password): info;
 *  - a team-only app (README / policy comments say so) whose broad policies are for `authenticated`, not `anon`: warning;
 *  - a no-argument SECURITY DEFINER function that only expires / cleans up rows: info;
 *  - an LLM-output sink in a file whose tools are read-only searches: info.
 */
import * as fs from 'fs';
import * as path from 'path';
import type { Finding } from '../types';
import { isExamplePath, isTestPath } from '../utils/pathContext';
import { SCANNER_FIXTURE_PATH_RE, isSecurityToolRepo, lineHasLiveServiceRoleJwt, verifySecretLine } from '../secrets/verifiedShape';
import { isTestishFileName } from '../utils/fixtureNames';

const JWT_RE = /\beyJ[\w-]{5,}\.(eyJ[\w-]{5,})\.[\w-]{10,}/g;

/** Every JWT on the line is past its `exp`. At least one token, none without `exp` or still valid. Payloads are decoded, never printed. */
export function allJwtsExpired(line: string, nowSec = Date.now() / 1000): boolean {
  let n = 0;
  for (const m of line.matchAll(JWT_RE)) {
    try {
      const exp = (JSON.parse(Buffer.from(m[1]!, 'base64url').toString('utf8')) as { exp?: unknown }).exp;
      if (typeof exp !== 'number' || exp >= nowSec) return false;
      n++;
    } catch {
      return false;
    }
  }
  return n > 0;
}

const JWT_STRIP_RE = /\beyJ[\w-]{5,}\.eyJ[\w-]{5,}\.[\w-]*/g;
const WEAK_PASSWORDS = new Set(['postgres', 'password', 'pass', 'passwd', 'root', 'admin', 'test', 'dev', 'secret', 'changeme', '123456', 'example', 'mysql', 'mongo', 'redis', 'guest', 'user']);
const LOCAL_HOST_RE = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|host\.docker\.internal|db|database|postgres|postgresql|mysql|mariadb|mongo|mongodb|redis|[\w-]*-db|[\w-]*_db)$/i;

/** A connection string whose credentials are the usual local-development ones (and nothing else secret-looking on the line). */
function localDevCredentialLine(line: string): boolean {
  const urls = [...line.matchAll(/[a-z][a-z0-9+.-]*:\/\/([^\s/:@'"]+):([^\s@'"]*)@([^\s/:?'"]+)/gi)];
  if (urls.length === 0) return false;
  const stripped = line.replace(/[a-z][a-z0-9+.-]*:\/\/[^\s/:@'"]+:[^\s@'"]*@[^\s/:?'"]+/gi, 'url://x');
  if (/(?:^|[^\w])(?:sk_live|sk-[A-Za-z0-9]{20}|AKIA[0-9A-Z]{12}|gh[pousr]_\w{20}|eyJ[\w-]{10,}\.eyJ)/.test(stripped)) return false;
  return urls.every((u) => {
    const user = u[1]!.toLowerCase();
    const pass = u[2]!.toLowerCase();
    return LOCAL_HOST_RE.test(u[3]!) && (pass === user || WEAK_PASSWORDS.has(pass) || /^\$\{?\w+/.test(pass));
  });
}

const LOCAL_DEV_FILE_RE = /(?:^|\/)(?:Dockerfile[\w.-]*|docker-compose[\w.-]*\.ya?ml|compose[\w.-]*\.ya?ml|package\.json|Makefile|[\w.-]*\.ya?ml|[\w.-]*\.sh)$/i;

const INTERNAL_RE =
  /\b(?:sign-?ups? (?:are |is )?(?:disabled|closed|turned off)|(?:disable[sd]?|no|closed) (?:public )?(?:sign-?ups?|registration)|(?:registration|sign-?ups?) (?:is |are )?(?:closed|disabled|by invitation)|invite[- ]only|two[- ]founders?|(?:internal|team)[- ]only)\b/i;
const POLICY_INTERNAL_RE = /\bteam_all\b|--[^\n]*\binternal (?:tool|team|app)\b/i;
const ANON_TITLE_RE = /\banon\b|anonymous|\bto public\b(?!\.)|\bpublic role\b|\beveryone\b|any ?one|any visitor/i;
const RLS_RULES = new Set(['rls-permissive-policy', 'realtime-table-exposed', 'storage-policy-permissive']);

function readDocs(projectPath: string): string {
  let out = '';
  for (const f of ['README.md', 'readme.md', 'README.rst', 'README', 'CLAUDE.md', 'AGENTS.md']) {
    try {
      out += `\n${fs.readFileSync(path.join(projectPath, f), 'utf8').slice(0, 60000)}`;
    } catch {
      /* missing */
    }
  }
  return out;
}

const WRITE_VERB_RE = /\.(?:insert|update|delete|upsert|create|remove|destroy|save|drop)\w*\s*\(|\b(?:exec|execSync|spawn|writeFile\w*|unlink|rmSync|sendMail|sendEmail|child_process)\b|method\s*:\s*['"](?:POST|PUT|PATCH|DELETE)/i;
const SEARCH_TOOL_RE = /\b(?:search|algolia|meilisearch|typesense|elasticsearch|similarity|retriev|lookup)\w*/i;

/**
 * A server action whose database write goes through a Supabase client built from the request's cookies (the helper the action imports calls
 * createServerClient(... cookies ...), no service-role key in it or in the action), on a table that the project's SQL puts behind RLS:
 * the database, not the action, decides what the caller may change.
 */
function writesThroughRlsSessionClient(file: string, line: number, sources: Map<string, string>): boolean {
  const src = sources.get(file) ?? '';
  if (!src || /service[_-]?role|supabaseAdmin|createAdminClient|adminClient/i.test(src)) return false;
  const lines = src.split('\n');
  const near = lines.slice(Math.max(0, line - 4), line + 2).join('\n');
  const table = /\.from\(\s*['"`]([\w.]+)['"`]/.exec(near)?.[1]?.split('.').pop();
  if (!table || !/\bsupabase\b/i.test(src)) return false;
  const imp = /import\s*\{[^}]*\bcreate\w*Client\b[^}]*\}\s*from\s*['"]([^'"]+)['"]/.exec(src)?.[1];
  const fromSsr = imp === '@supabase/ssr' || (imp && /@supabase\/auth-helpers/.test(imp));
  let cookieBound = Boolean(fromSsr);
  if (!cookieBound && imp && /supabase\/(?:server|ssr)/i.test(imp)) {
    const tail = imp.replace(/^(?:@|~)\//, '').replace(/^(?:\.{1,2}\/)+/, '');
    for (const [k, v] of sources) {
      if (!/\.[cm]?[jt]sx?$/.test(k)) continue;
      const noExt = k.replace(/\.[cm]?[jt]sx?$/, '').replace(/\/index$/, '');
      if ((noExt === tail || noExt.endsWith(`/${tail}`)) && /createServerClient|createRouteHandlerClient|createServerActionClient|createServerComponentClient/.test(v) && /\bcookies\b/.test(v) && !/service[_-]?role|SERVICE_ROLE/i.test(v)) cookieBound = true;
    }
  }
  if (!cookieBound) return false;
  const tableRe = new RegExp(`alter\\s+table\\s+(?:only\\s+)?(?:if\\s+exists\\s+)?(?:["']?public["']?\\.)?["']?${table.replace(/[^\w]/g, '')}["']?\\s+enable\\s+row\\s+level\\s+security`, 'i');
  for (const [k, v] of sources) if (/\.sql$/i.test(k) && tableRe.test(v)) return true;
  return false;
}

function note(f: Finding, severity: Finding['severity'], text: string): void {
  f.severity = severity;
  f.description = `${f.description} Note: ${text}`;
}


/** `.env.test`, `.env.ci`: environment files for the test / CI run. */
const TEST_ENV_RE = /(?:^|\/)\.env\.(?:test|testing|ci|e2e)(?:\.[\w-]+)?$/i;
/** A value in the shape of a live provider credential (not a placeholder): stays critical even in test code. */
const LIVE_KEY_LINE_RE = /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}|\bAKIA(?!IOSFODNN7EXAMPLE)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bxox[abprs]-[A-Za-z0-9-]{20,}/;
/** The key-shaped part of the line, with enough variety to be a real credential (not `sk_live_xxxxxxxx` or a run of one character). */
function liveShapedKey(line: string): boolean {
  const m = LIVE_KEY_LINE_RE.exec(line);
  if (!m) return false;
  const body = m[0].replace(/^(?:sk|rk)_live_|^gh[pousr]_|^xox[abprs]-|^AKIA/, '');
  return new Set(body.toLowerCase()).size >= 10 && !/(.)\1{5,}|example|dummy|fake|sample|placeholder|test|xxxx|1234/i.test(body);
}
/** Seed / demo / example code a developer runs by hand: sample data, never a request handler. */
const SEED_DEMO_PATH_RE = /(?:^|\/)(?:seeds?|seeders?|seeding|demos?|examples?|samples?|stubs?|playground|sandbox)\/|(?:^|\/)(?:seed|seeds|demo|example|sample)[-_.][^/]*\.[\w.]+$|[-_.](?:seed|seeds|demo|example)\.[\w.]+$/i;
/** Firebase / Google client configuration shipped inside every app build: an identifier, not a secret. */
const FIREBASE_CLIENT_FILE_RE = /(?:^|\/)(?:google-services\.json|GoogleService-Info\.plist)$/;
/** The public Azure Storage emulator (Azurite) account: its name and key are published in Microsoft's documentation. */
const AZURITE_RE = /devstoreaccount1|Eby8vdM02xNOcqFlqUwJ/;
/** Object-store / database services started in a compose file for local development, with their documented default or example credentials. */
const COMPOSE_DEV_CRED_RE = /\bMINIO_(?:ROOT_(?:USER|PASSWORD)|ACCESS_KEY|SECRET_KEY)\b|\bminioadmin\b|AKIAIOSFODNN7EXAMPLE|wJalrXUtnFEMI[\w/+]*EXAMPLEKEY|\b(?:POSTGRES|MYSQL|MARIADB|MONGO\w*|REDIS|RABBITMQ)_\w*PASS(?:WORD)?\s*[:=]\s*['"]?(?:postgres|password|root|admin|example|secret|test|dev|changeme|guest)['"]?\s*$/i;
/** Folders for developer machines only (local stacks, dev signing keys). */
const DEV_DIR_RE = /(?:^|\/)(?:dev|devel|\.devcontainer)\//i;

/** Folders and files of QA, spec, fixture, mock and script code that a developer runs, never a request handler. */
const QA_MOCK_SCRIPT_DIR_RE = /(?:^|\/)(?:qa|specs?|fixtures?|mocks?|__mocks__|__fixtures__|scripts?)\/|\.(?:test|spec)\.[\w.]+$/i;
/** Injection / eval rules whose input in those places is the developer's own. */
const DEV_CODE_RULES = new Set(['eval-usage', 'py-eval-exec', 'sql-injection', 'py-sql-fstring']);

/** Demotions for a hardcoded-secret finding whose file or value says it is a fixture, an emulator default or a client config. Returns true when handled. */
function softenSecretByContext(f: Finding, line: string, nextLine: string): boolean {
  const file = f.file ?? '';
  if (FIREBASE_CLIENT_FILE_RE.test(file)) {
    note(f, 'info', 'this is the Firebase / Google client configuration that ships inside every app build; its API key identifies the project and is restricted through Firebase rules and API key restrictions, it is not a server secret.');
    return true;
  }
  if (AZURITE_RE.test(line)) {
    note(f, 'info', 'this is the account name and key of the public Azure Storage emulator (Azurite), published in Microsoft\'s documentation; it only works against a local emulator.');
    return true;
  }
  if (/PRIVATE KEY-----/.test(line) && (/PRIVATE KEY-----(?:\\n|\s)*\.\.\./.test(line) || (/PRIVATE KEY-----\s*[",']?\s*,?\s*$/.test(line) && /^\s*(?:\.\.\.|…)/.test(nextLine)))) {
    note(f, 'info', 'a private-key header followed by an ellipsis is documentation text, not a key.');
    return true;
  }
  // A committed service_role JWT that could be live is public in the repository wherever it sits (scripts/, tools/, dev/, db/, seed files, even test folders):
  // only a stand-in (example / local / test project, the local demo key, expired) is demoted. Judged by the payload, not the path.
  if (lineHasLiveServiceRoleJwt(line)) return false;
  const scriptLike = !isTestPath(file) && !isExamplePath(file) && !isTestishFileName(file) && !TEST_ENV_RE.test(file);
  // Scripts, QA and seed code a developer runs are committed and public too: a value with the verified shape of a live provider key is not demoted there
  // (the shape check below decides critical or warning). Test, fixture, mock and docs-example paths keep the warning cap.
  if (scriptLike && !SEED_DEMO_PATH_RE.test(file) && liveShapedKey(line)) return false;
  if (isTestPath(file) || isExamplePath(file) || isTestishFileName(file) || TEST_ENV_RE.test(file) || QA_MOCK_SCRIPT_DIR_RE.test(file) || SEED_DEMO_PATH_RE.test(file)) {
    // A value shaped like a live provider key (valid length and variety) is still worth a look here (a real key pasted into a test is leaked), but never critical:
    // test, fixture, mock, seed and demo code is not deployed.
    if (liveShapedKey(line)) {
      note(f, 'warning', 'in test, fixture, mock, seed or demo code, but the value is shaped like a live provider key (valid length and variety). If it is real, it is leaked: rotate it and keep it out of the repository; if it is a fixture, use an obvious fake.');
      return true;
    }
    note(f, 'info', 'in test, fixture, mock, seed or demo code (not deployed), so a value here is a fixture. Check it is not a real credential.');
    return true;
  }
  if (LOCAL_DEV_FILE_RE.test(file) && COMPOSE_DEV_CRED_RE.test(line.trim()) && !LIVE_KEY_LINE_RE.test(line)) {
    note(f, 'info', 'a documented default / example credential for a local development service started by this file (object storage or database). Use real secrets from the environment in production.');
    return true;
  }
  if (DEV_DIR_RE.test(file) && /\.(?:key|pem|p12|pfx|gpg|asc)$/i.test(file)) {
    note(f, 'info', 'in a developer-environment folder (dev/): usually a throwaway key for a local stack. Confirm it is not used anywhere that is deployed.');
    return true;
  }
  return false;
}

export function softenFindings(projectPath: string, sources: Map<string, string>, findings: Finding[]): void {
  let docs: string | undefined;
  let toolRepo: boolean | undefined;
  const securityTool = (): boolean => (toolRepo ??= isSecurityToolRepo(projectPath, readDocs(projectPath)));
  const lineOf = (f: Finding): string => sources.get(f.file ?? '')?.split('\n')[(f.line ?? 1) - 1] ?? '';
  for (const f of findings) {
    if (!f.file || f.severity === 'info') continue;
    if (f.rule === 'hardcoded-secret' && f.severity === 'critical') {
      const line = lineOf(f);
      const nextLine = sources.get(f.file)?.split('\n')[f.line ?? 1] ?? '';
      if (softenSecretByContext(f, line, nextLine)) continue;
      // A security tool's own fixtures and contract cases hold sample secrets on purpose.
      if (securityTool() && SCANNER_FIXTURE_PATH_RE.test(f.file.replace(/\\/g, '/'))) {
        note(f, 'info', 'this repository is itself a security / scanner / pentest tool and the value sits in a fixture, contract case or pattern file: sample secrets are expected there. Check it is not a real credential.');
        continue;
      }
      // Critical needs a verified live-credential shape (provider prefix and length, a service-role JWT, a private key with a body, a connection string with a real password).
      const verdict = verifySecretLine(f.file, (sources.get(f.file) ?? '').split('\n'), (f.line ?? 1) - 1);
      if (verdict.hadHigh && !verdict.verified) {
        note(f, 'warning', `the value does not have the verified shape of a live credential (${verdict.reason ?? 'unverified'}), so it is reported as a warning. If it is a real secret, rotate it and move it out of source.`);
        continue;
      }
      if (allJwtsExpired(line) && !(line.replace(JWT_STRIP_RE, ' ').match(/\b(?:sk_live|AKIA[0-9A-Z]{12}|gh[pousr]_\w{20})/))) {
        note(f, 'info', 'the token\'s expiry (exp) is in the past, so it no longer authenticates anyone (typical of a committed database dump or an old fixture). Delete the file if it is not needed.');
        continue;
      }
    }
    if (DEV_CODE_RULES.has(f.rule) && QA_MOCK_SCRIPT_DIR_RE.test(f.file) && !isTestPath(f.file)) {
      note(f, 'info', 'in test, QA, spec, fixture, mock or script code, which a developer runs with their own input and is not deployed as a request handler.');
      continue;
    }
    if ((f.rule === 'hardcoded-secret' || f.rule === 'docker-secret-in-env') && f.severity === 'critical' && LOCAL_DEV_FILE_RE.test(f.file) && localDevCredentialLine(lineOf(f))) {
      note(f, 'info', 'these are local-development credentials (a localhost / compose-service database with a default or matching user and password), not a deployed secret. Use real secrets from the environment in production.');
      continue;
    }
    if (RLS_RULES.has(f.rule) && f.severity === 'critical' && !/invit|token|secret|credential|passw|api[_-]?key|session|payment|card/i.test(f.title) && /authenticated/i.test(f.title) && !ANON_TITLE_RE.test(f.title.replace(/\bauthenticated\b/gi, ''))) {
      docs ??= readDocs(projectPath);
      let policyText = '';
      for (const [k, v] of sources) if (/\.sql$/i.test(k)) policyText += `\n${v.slice(0, 200000)}`;
      if (INTERNAL_RE.test(docs) || POLICY_INTERNAL_RE.test(policyText)) {
        note(f, 'warning', 'the project describes itself as an internal / team-only app and this policy is for signed-in users only (not anon), so it is a shared-workspace design choice rather than an open table. Scope it to the owner if accounts can ever be created by outsiders.');
        continue;
      }
    }
    if (f.rule === 'security-definer-rls-bypass' && /\.sql$/i.test(f.file)) {
      const lines = (sources.get(f.file) ?? '').split('\n');
      const at = (f.line ?? 1) - 1;
      let start = -1;
      for (let i = at; i >= Math.max(0, at - 4); i--) if (/\bcreate\s+(?:or\s+replace\s+)?function\b/i.test(lines[i]!)) { start = i; break; }
      if (start >= 0) {
        const body = lines.slice(start, start + 40).join('\n');
        const end = body.search(/\$\$\s*;|\blanguage\s+\w+\s*;/i);
        const fn = end > 0 ? body.slice(0, end + 8) : body;
        if (/function\s+[\w."]+\s*\(\s*\)/i.test(fn) && /\bdelete\s+from\b/i.test(fn) && !/role|permission|admin|credit|balance|subscription|payment|grant/i.test(fn) && /expir(?:e|ed|es|y|ation)/i.test(fn) && !/\breturn\s+query\b|\bselect\b[\s\S]*\binto\b/i.test(fn)) {
          note(f, 'info', 'a no-argument function that only expires / cleans up rows takes no caller input and returns no data; restrict who may call it (revoke execute from anon) if it is exposed.');
        }
      }
    }
    if (f.rule === 'server-action-no-auth' && writesThroughRlsSessionClient(f.file, f.line ?? 1, sources)) {
      note(f, 'info', "the write goes through a Supabase client built from the caller's cookies, on a table whose Row Level Security is enabled in this project's SQL, so the database applies the caller's policies. Still check the policy is scoped to the user or tenant, and resolve the user when the action needs one.");
      continue;
    }
    if (f.rule === 'llm-output-to-sink') {
      const src = sources.get(f.file) ?? '';
      if (src && SEARCH_TOOL_RE.test(src) && !WRITE_VERB_RE.test(src)) {
        note(f, 'info', 'the tools this file lets the model call are read-only searches (no write, delete, command or outbound-mutation call in the file).');
      }
    }
  }
}
