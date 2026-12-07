/**
 * Optional Gitleaks adapter (https://github.com/gitleaks/gitleaks, MIT).
 *
 * Decision: Gitleaks is distributed as a Go binary, so we neither vendor it nor
 * download it. If a `gitleaks` executable is already on PATH we run it in
 * no-git directory mode with `--redact` (it never prints the secret), parse its
 * JSON report, and merge its hits with our own detectors (deduplicated by
 * file:line). Set DEPLOYREADY_GITLEAKS=0 to disable. Any failure is silent:
 * the built-in detectors always run regardless.
 */
import { execFile } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { makeFinding } from '../utils/finding';
import type { Finding, Severity } from '../types';
import { detectSecrets } from './detect';
import { isNonProdPath } from './precision';
import { isPublicByDesignKey } from './publicByDesign';

export interface GitleaksHit {
  ruleId: string;
  description: string;
  file: string;
  line: number;
}

/** Locate an executable `gitleaks` on PATH (no shell, no download). */
export function findGitleaks(env: NodeJS.ProcessEnv = process.env): string | null {
  if (env.DEPLOYREADY_GITLEAKS === '0') return null;
  const names = process.platform === 'win32' ? ['gitleaks.exe', 'gitleaks'] : ['gitleaks'];
  for (const dir of (env.PATH ?? '').split(path.delimiter)) {
    if (!dir) continue;
    for (const n of names) {
      const p = path.join(dir, n);
      try {
        fs.accessSync(p, fs.constants.X_OK);
        if (fs.statSync(p).isFile()) return p;
      } catch {
        /* not here */
      }
    }
  }
  return null;
}

/** Parse a Gitleaks JSON report (array of findings). Secret/Match fields are ignored. */
export function parseGitleaksReport(json: string, projectPath: string): GitleaksHit[] {
  let data: unknown;
  try {
    data = JSON.parse(json);
  } catch {
    return [];
  }
  if (!Array.isArray(data)) return [];
  const root = path.resolve(projectPath);
  const out: GitleaksHit[] = [];
  for (const r of data as Record<string, unknown>[]) {
    if (!r || typeof r !== 'object') continue;
    const file = typeof r.File === 'string' ? r.File : '';
    const line = typeof r.StartLine === 'number' ? r.StartLine : 0;
    if (!file) continue;
    const abs = path.resolve(root, file);
    const rel = path.relative(root, abs).split(path.sep).join('/');
    if (rel.startsWith('..')) continue;
    out.push({
      ruleId: typeof r.RuleID === 'string' ? r.RuleID.slice(0, 80) : 'gitleaks',
      description: typeof r.Description === 'string' ? r.Description.slice(0, 160) : '',
      file: rel,
      line,
    });
  }
  return out;
}

/** Run gitleaks (if installed) over a directory. Resolves to [] on any problem. */
export function runGitleaks(projectPath: string, bin: string | null = findGitleaks(), timeoutMs = 120_000): Promise<GitleaksHit[]> {
  if (!bin) return Promise.resolve([]);
  let tmp: string;
  try {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-gitleaks-'));
  } catch {
    return Promise.resolve([]);
  }
  const report = path.join(tmp, 'report.json');
  const args = ['detect', '--no-git', '--source', path.resolve(projectPath), '--report-format', 'json', '--report-path', report, '--redact', '--no-banner', '--exit-code', '0', '--log-level', 'error'];
  return new Promise((resolve) => {
    execFile(bin, args, { timeout: timeoutMs, maxBuffer: 1024 * 1024, windowsHide: true }, () => {
      let hits: GitleaksHit[] = [];
      try {
        hits = parseGitleaksReport(fs.readFileSync(report, 'utf8'), projectPath);
      } catch {
        hits = [];
      }
      fs.rmSync(tmp, { recursive: true, force: true });
      resolve(hits);
    });
  });
}

/** Generic Gitleaks rules are noisier: report them as possible (warning), the rest as critical. */
const GENERIC_RULE_RE = /^generic|entropy/i;

/** Gitleaks rules that match a token SHAPE shared by public and secret values (a JWT can be a public anon key). */
const SHAPE_ONLY_RULE_RE = /^(?:jwt|jwt-base64)$/i;
/** Rules that match an auth header in a curl example: the value is often a placeholder in docs. */
const HEADER_RULE_RE = /curl|header/i;
const JWT_RE = /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g;
const TOKEN_RE = /[A-Za-z0-9_\-.+/=]{16,}/g;
/** Placeholder words in a docs / snippet value: `YOUR_API_KEY`, `<token>`, `sk-tm-...`, `xxxx`. */
const PLACEHOLDER_RE = /\bYOUR[_-]?[A-Z0-9_]*(?:KEY|TOKEN|SECRET)\b|\byour[-_](?:api[-_])?(?:key|token|secret)\b|<[^<>\s]{2,40}>|&lt;[^&\s]{2,40}&gt;|\$\{?[A-Z_][A-Z0-9_]*\}?|\.\.\.|…|x{6,}|\bplaceholder\b|\bexample\b|\bdummy\b|\bfake\b|\bchangeme\b/i;
const AUTH_LINE_RE = /(?:^|\s)(?:-u|--user)\s|authorization|api[-_]?key|x-[\w-]*(?:token|key|secret|auth)\b|bearer|\btoken\b|cookie:/i;
const MAX_LINE_FILE_BYTES = 2 * 1024 * 1024;

function jwtRole(token: string): string | null {
  const parts = token.split('.');
  if (parts.length < 2) return null;
  try {
    const j = JSON.parse(Buffer.from(parts[1]!.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')) as { role?: unknown };
    return typeof j.role === 'string' ? j.role : null;
  } catch {
    return null;
  }
}

/** The text of line `line` (1-based) of `file` inside `root` (plus `extra` following lines, newline-joined), or null. Bounded; never throws. */
export function readHitLine(root: string, file: string, line: number, extra = 0): string | null {
  if (!line) return null;
  try {
    const abs = path.resolve(root, file);
    const rel = path.relative(path.resolve(root), abs);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return null;
    if (fs.statSync(abs).size > MAX_LINE_FILE_BYTES) return null;
    const lines = fs.readFileSync(abs, 'utf8').split(/\r?\n/);
    if (line > lines.length) return null;
    return lines.slice(line - 1, line + extra).join('\n');
  } catch {
    return null;
  }
}

export type GitleaksVerdict =
  | { kind: 'public'; why: string }
  | { kind: 'placeholder'; why: string }
  | { kind: 'report'; severity: Severity; possible: boolean; why?: string };

/**
 * Second opinion on one Gitleaks hit, from the flagged line (Gitleaks runs with --redact, so the value comes from
 * the file itself). 0.8.0 reported every non-generic hit as critical; on 100 real apps most of those were Supabase
 * anon keys (public by design), and docs snippets with `YOUR_API_KEY`. Now:
 *  - a line whose only key-like values are public by design (anon JWT, publishable keys): dropped;
 *  - a docs / snippet header whose value is a placeholder: dropped;
 *  - a JWT DeployReady cannot decode to a role, or a hit in test / mock / example code: a warning, not critical;
 *  - a service_role JWT, or a value DeployReady's own detectors confirm: critical as before.
 */
export function judgeGitleaksHit(h: GitleaksHit, lineText: string | null): GitleaksVerdict {
  const generic = GENERIC_RULE_RE.test(h.ruleId);
  const nonProd = isNonProdPath(h.file);
  if (lineText === null) return { kind: 'report', severity: generic ? 'warning' : nonProd ? 'warning' : 'critical', possible: generic };
  const line = lineText
    .split('\n')
    .map((l) => (l.length > 4000 ? l.slice(0, 4000) : l))
    .join('\n');
  const jwts = line.match(JWT_RE) ?? [];
  const roles = jwts.map(jwtRole);
  if (roles.includes('service_role')) return { kind: 'report', severity: 'critical', possible: false };
  const confirmed = detectSecrets(line).some((d) => d.confidence === 'high');
  const tokens = (line.match(TOKEN_RE) ?? []).filter((t) => /\d/.test(t) && /[A-Za-z]/.test(t));
  const publicTokens = tokens.filter((t) => isPublicByDesignKey(h.file, line, t.replace(/^[^A-Za-z0-9]+|[^A-Za-z0-9_-]+$/g, '')));
  const anonOnly = jwts.length > 0 && roles.every((r) => r === 'anon');
  if (!confirmed && (anonOnly || (publicTokens.length > 0 && publicTokens.length === tokens.length))) {
    return { kind: 'public', why: 'the value is a public-by-design key (a Supabase anon / publishable key or similar) that ships to every browser; it is protected by RLS or provider rules, not by secrecy' };
  }
  // Only the lines that carry the credential count (`-H "Authorization: …"`, `-u user:pass`), not the rest of the command.
  const authLines = line.split('\n').filter((l) => AUTH_LINE_RE.test(l));
  if (!confirmed && HEADER_RULE_RE.test(h.ruleId) && authLines.length > 0 && authLines.every((l) => PLACEHOLDER_RE.test(l))) {
    return { kind: 'placeholder', why: 'the header value is a placeholder in an example' };
  }
  if (generic) return { kind: 'report', severity: 'warning', possible: true };
  if (nonProd && !confirmed) {
    return { kind: 'report', severity: 'warning', possible: true, why: 'it sits in test, mock, example or CI code, so it is reported as a warning; check it is not a real key' };
  }
  if (SHAPE_ONLY_RULE_RE.test(h.ruleId) && !confirmed) {
    return { kind: 'report', severity: 'warning', possible: true, why: 'the JWT could not be decoded to a privileged role, so it is reported as a warning' };
  }
  return { kind: 'report', severity: 'critical', possible: false };
}

/** Gitleaks hits not already reported by the built-in detectors, as findings. `projectPath` lets each hit be re-judged from its line. */
export function gitleaksToFindings(hits: GitleaksHit[], existing: Finding[], projectPath?: string): Finding[] {
  const taken = new Set(existing.filter((f) => f.file && f.line).map((f) => `${f.file}:${f.line}`));
  const out: Finding[] = [];
  for (const h of hits) {
    const key = `${h.file}:${h.line}`;
    if (taken.has(key)) continue;
    taken.add(key);
    // A curl example spans lines (`curl … \` then `-H "Authorization: …"`); Gitleaks reports the first one.
    const extra = HEADER_RULE_RE.test(h.ruleId) ? 4 : 0;
    const verdict = projectPath === undefined ? judgeLegacy(h) : judgeGitleaksHit(h, readHitLine(projectPath, h.file, h.line, extra));
    if (verdict.kind !== 'report') continue;
    const possible = verdict.possible;
    out.push(
      makeFinding({
        rule: possible ? 'possible-hardcoded-secret' : 'hardcoded-secret',
        title: possible ? 'Possible hardcoded secret (reported by Gitleaks)' : 'Hardcoded secret / credential in source (reported by Gitleaks)',
        severity: verdict.severity,
        category: 'security',
        source: 'static',
        file: h.file,
        line: h.line || undefined,
        owasp: 'A02:2025',
        cwe: 'CWE-798',
        description: `Gitleaks rule "${h.ruleId}"${h.description ? ` (${h.description})` : ''} matched in ${h.file}.${verdict.why ? ` Not critical: ${verdict.why}.` : ''}`,
        recommendation: possible
          ? 'Check whether this is a real credential. If it is, move it to an environment variable or secret manager and rotate it; if it is a placeholder or public key, you can ignore this.'
          : 'Move the secret to an environment variable or secret manager, rotate the exposed value immediately, and ensure it is gitignored.',
        evidence: `gitleaks: ${h.ruleId}`,
      }),
    );
  }
  return out;
}

/** 0.8.0 behaviour (no project path to read the line from): generic rules are warnings, the rest critical. */
function judgeLegacy(h: GitleaksHit): GitleaksVerdict {
  const generic = GENERIC_RULE_RE.test(h.ruleId);
  return { kind: 'report', severity: generic ? 'warning' : 'critical', possible: generic };
}

/** Convenience: run (if installed) and convert. Never throws. */
export async function gitleaksFindings(projectPath: string, existing: Finding[]): Promise<Finding[]> {
  try {
    return gitleaksToFindings(await runGitleaks(projectPath), existing, projectPath);
  } catch {
    return [];
  }
}
