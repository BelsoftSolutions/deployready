/**
 * Git-history secret scan. A secret that was committed and later deleted is still readable by anyone
 * with the repository, so it must be rotated. We read `git log -p` (local, read-only, no shell) and
 * apply the same secret-shape detectors as the working-tree scan to every ADDED line.
 *
 * Bounded: at most `maxCommits` commits (newest first), `maxBytes` of diff output and `timeoutMs`
 * of wall time; lockfiles, minified bundles and vendored folders are excluded from the diff. Opt out
 * with `--no-history` or DEPLOYREADY_HISTORY=0.
 *
 * No secret value is ever stored in a finding: evidence is the short commit hash, the file and the
 * secret TYPE. Values live only in memory (as a hash) long enough to check whether the same secret is
 * still in the working tree (then the normal scan already reports it).
 */
import { spawn } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { makeFinding, makeNote } from '../utils/finding';
import { isEnvTemplate, isExamplePath, isTestPath } from '../utils/pathContext';
import { isNonProdPath } from './precision';
import { verifySpan } from './verifiedShape';
import { isEnvTemplateName, isTestishFileName } from '../utils/fixtureNames';
import type { Finding } from '../types';
import { detectionConfidence, scanLine } from './scan';
import { historySpanType, isPublicOrHarmless } from './secretTypes';
import { isPublicByDesignKey } from './publicByDesign';

export interface HistoryOptions {
  /** Newest commits to read. Default 3000. */
  maxCommits?: number;
  /** Stop after this many bytes of diff output. Default 48 MB. */
  maxBytes?: number;
  /** Wall-clock cap. Default 45 s. */
  timeoutMs?: number;
}

export interface HistoryResult {
  findings: Finding[];
  /** `scanned`, or why nothing was scanned (`no-git`, `disabled`, `error`). */
  state: 'scanned' | 'no-git' | 'disabled' | 'error';
  commits: number;
  shallow: boolean;
  /** A cap (commits, bytes, time) ended the scan before the oldest commit. */
  truncated: boolean;
  reason: string;
}

const MAX_LINE = 2000;
const MAX_FINDINGS = 25;

const EXCLUDES = [
  ':(exclude)**/node_modules/**',
  ':(exclude)**/vendor/**',
  ':(exclude)**/dist/**',
  ':(exclude)**/build/**',
  ':(exclude)*package-lock.json',
  ':(exclude)*yarn.lock',
  ':(exclude)*pnpm-lock.yaml',
  ':(exclude)*.lock',
  ':(exclude)*.min.js',
  ':(exclude)*.min.css',
  ':(exclude)*.map',
  ':(exclude)*.svg',
  ':(exclude)*.ipynb',
];

const GIT_ENV = { ...process.env, GIT_TERMINAL_PROMPT: '0', GIT_OPTIONAL_LOCKS: '0' };
const baseArgs = (root: string): string[] => ['-c', 'core.fsmonitor=false', '-C', root];

function git(root: string, args: string[], timeoutMs = 8000): Promise<{ ok: boolean; out: string }> {
  return new Promise((resolve) => {
    let out = '';
    let done = false;
    const finish = (ok: boolean): void => {
      if (done) return;
      done = true;
      resolve({ ok, out });
    };
    try {
      const child = spawn('git', [...baseArgs(root), ...args], { env: GIT_ENV, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true });
      const t = setTimeout(() => {
        child.kill();
        finish(false);
      }, timeoutMs);
      child.stdout.on('data', (d: Buffer) => {
        if (out.length < 100_000) out += d.toString('utf8');
      });
      child.on('error', () => {
        clearTimeout(t);
        finish(false);
      });
      child.on('close', (code) => {
        clearTimeout(t);
        finish(code === 0);
      });
    } catch {
      finish(false);
    }
  });
}

interface Hit {
  type: string;
  file: string;
  commit: string;
  digest: string;
  /** Raw value, kept only in memory until the HEAD check. */
  value: string;
  /** The value has the verified shape of a live credential (provider prefix and length, service-role JWT, private key with a body, connection string with a real password). */
  verified: boolean;
  /** Found in committed build output (.next, .nuxt, ...) or is a framework dev-preview key: regenerated on every build, not a deploy credential. */
  generated: boolean;
}

const DATA_DIR_RE = /(?:^|\/)(?:traces?|fixtures?|samples?|snapshots?|testdata|mocks?|dumps?|recordings?|cassettes)\//i;
/** Build output folders: whatever a framework wrote there is regenerated on the next build. */
const BUILD_OUTPUT_RE = /(?:^|\/)(?:\.next|\.nuxt|\.output|\.svelte-kit|\.turbo|\.vercel|\.open-next|\.parcel-cache|\.angular|dist|build|out)\//i;
/** Next.js generates these per build / per dev run (preview mode, server action encryption): not credentials for any service. */
const FRAMEWORK_DEV_KEY_RE = /previewMode(?:Id|SigningKey|EncryptionKey)|serverActions?EncryptionKey|NEXT_SERVER_ACTIONS_ENCRYPTION_KEY|"encryptionKey"/;
export const isBuildOutputPath = (rel: string): boolean => BUILD_OUTPUT_RE.test(rel);
const skipPath = (rel: string): boolean => DATA_DIR_RE.test(rel) || isNonProdPath(rel) || isTestPath(rel) || isExamplePath(rel) || isEnvTemplate(rel) || isEnvTemplateName(rel) || isTestishFileName(rel);

/** Files tracked at HEAD (bounded). Empty when git cannot list them. */
function trackedFiles(root: string, timeoutMs = 8000): Promise<string[]> {
  return new Promise((resolve) => {
    let out = '';
    let done = false;
    const finish = (): void => {
      if (done) return;
      done = true;
      resolve(out.split('\0').filter(Boolean).slice(0, 6000));
    };
    try {
      const child = spawn('git', [...baseArgs(root), 'ls-files', '-z'], { env: GIT_ENV, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true });
      const t = setTimeout(() => {
        child.kill();
        finish();
      }, timeoutMs);
      child.stdout.on('data', (d: Buffer) => {
        if (out.length < 4_000_000) out += d.toString('utf8');
      });
      child.on('error', () => {
        clearTimeout(t);
        out = '';
        finish();
      });
      child.on('close', () => {
        clearTimeout(t);
        finish();
      });
    } catch {
      finish();
    }
  });
}

/** Which of `values` are still in a file committed at HEAD (any file, not only the one the history hit came from)? Those belong to the working-tree rule. */
async function valuesStillCommitted(root: string, hits: Hit[]): Promise<Set<string>> {
  const left = new Set(hits.map((h) => h.value));
  const found = new Set<string>();
  if (left.size === 0) return found;
  // Same file first (cheap and by far the most common), then the rest of the tracked tree.
  const sameFile = new Map<string, Hit[]>();
  for (const h of hits) sameFile.set(h.file, [...(sameFile.get(h.file) ?? []), h]);
  const files = [...new Set([...sameFile.keys(), ...(await trackedFiles(root))])];
  for (const file of files) {
    if (left.size === 0) break;
    try {
      const abs = path.join(root, ...file.split('/'));
      const st = fs.statSync(abs);
      if (!st.isFile() || st.size > 2_000_000) continue;
      const text = fs.readFileSync(abs, 'utf8');
      for (const v of left) {
        if (text.includes(v)) {
          found.add(v);
          left.delete(v);
        }
      }
    } catch {
      /* unreadable or deleted */
    }
  }
  return found;
}

export function historyDisabledByEnv(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.DEPLOYREADY_HISTORY === '0';
}

/** Parse one `git log -p -U0` stream line by line (exported for tests). */
/**
 * `-----BEGIN PRIVATE KEY-----` as a string in code (`.replace('-----BEGIN PRIVATE KEY-----', '')`, a regex, a `startsWith` check): the line holds the
 * marker and then closes the string or call, with no key body behind it. A committed key has the header at the end of the line or followed by the body.
 */
export function pemMarkerIsCode(text: string): boolean {
  const m = /-----BEGIN (?:[A-Z0-9 ]*)PRIVATE KEY(?: BLOCK)?-----([^\n]*)/.exec(text);
  if (!m) return false;
  const rest = m[1]!.trim();
  if (/^["'`)\]}.,;/|]/.test(rest) || /^(?:\\[rn]|\s)*(?:\$\{|%s|\{)/.test(rest)) return true;
  return /\.(?:replace|replaceAll|startsWith|includes|indexOf|match|test|split)\s*\(|new RegExp\(|\/-----BEGIN/.test(text) && !/[A-Za-z0-9+/]{40,}/.test(rest);
}

const FIREBASE_WEB_KEY_RE = /^AIza[\w-]{30,}$/;
const FIREBASE_API_KEY_FIELD_RE = /(?<![\w$])["']?apiKey["']?\s*[:=]/;
const FIREBASE_CONFIG_FIELD_RE = /(?<![\w$])["']?(?:authDomain|messagingSenderId|storageBucket)["']?\s*[:=]/;
/** How many added lines may sit between `apiKey` and another field of the same config object. */
const CONFIG_SPAN = 8;

export class HistoryParser {
  private commit = '';
  private file = '';
  private skip = false;
  /** A PEM header seen at the end of an added line: confirmed once the following added lines carry a key body. */
  private pem: { body: number; sample: string } | null = null;
  /** Position among the added lines of the current hunk, and where a Firebase web config field was last seen in it. */
  private added = 0;
  private configAt = -Infinity;
  private recentKeys: { hit: Hit; at: number }[] = [];
  commits = 0;
  readonly hits: Hit[] = [];
  private readonly seen = new Set<string>();

  private newHunk(): void {
    this.added = 0;
    this.configAt = -Infinity;
    this.recentKeys = [];
  }

  /** A `firebaseConfig` object is written over several lines: its `apiKey` is public by design, like the one-line form. */
  private noteFirebaseConfig(text: string): void {
    this.added++;
    // The object closed: a key further down belongs to something else.
    if (/^\s*\}/.test(text)) {
      this.configAt = -Infinity;
      this.recentKeys = [];
    }
    if (!FIREBASE_CONFIG_FIELD_RE.test(text)) return;
    this.configAt = this.added;
    for (const r of this.recentKeys) {
      const i = this.added - r.at <= CONFIG_SPAN ? this.hits.indexOf(r.hit) : -1;
      if (i >= 0) this.hits.splice(i, 1);
    }
    this.recentKeys = [];
  }

  feed(line: string): void {
    if (line.startsWith('\x01') || line.startsWith('+++ ') || line.startsWith('@@')) this.newHunk();
    if (line.startsWith('\x01')) {
      this.commit = line.slice(1).trim();
      this.commits++;
      this.file = '';
      this.pem = null;
      return;
    }
    if (line.startsWith('+++ ')) {
      const p = line.slice(4);
      this.file = p === '/dev/null' ? '' : p.replace(/^b\//, '').replace(/^"|"$/g, '');
      this.pem = null;
      this.skip = !this.file || skipPath(this.file);
      return;
    }
    if (this.skip || !this.file || line.charCodeAt(0) !== 43 /* + */) return;
    const text = line.length > MAX_LINE ? line.slice(1, MAX_LINE) : line.slice(1);
    this.noteFirebaseConfig(text);
    if (text.length < 8) return;
    if (this.pem) {
      const t = text.trim();
      if (/^[A-Za-z0-9+/=]{32,}$/.test(t)) {
        this.pem.body += t.length;
        this.pem.sample += t;
        if (this.pem.body >= 64 && new Set(this.pem.sample).size >= 12) {
          this.add('private_key', this.pem.sample, true, text);
          this.pem = null;
        }
        return;
      }
      this.pem = null;
    }
    const pemCode = pemMarkerIsCode(text);
    for (const s of scanLine(text)) {
      if (pemCode && s.id === 'private-key') continue;
      if (s.kind === 'kv' && isPublicOrHarmless(s.key ?? '', s.value)) continue;
      if (isPublicByDesignKey(this.file, text, s.value, s.key ?? '')) continue;
      const type = historySpanType(s, text);
      if (!type) continue;
      // A secret-named high-entropy literal has no provider shape: it is kept as an unverified (warning) hit.
      const high = detectionConfidence(s) === 'high';
      if (s.id === 'private-key') {
        if (verifySpan(this.file, [text], 0, s) === null) this.add(type, s.value, true, text);
        else if (/-----BEGIN[^\n]*-----\s*["'`,]?\s*$/.test(text)) this.pem = { body: 0, sample: '' };
        continue;
      }
      const verified = high && verifySpan(this.file, [text], 0, s) === null;
      if (high && !verified) continue;
      const webKey = FIREBASE_WEB_KEY_RE.test(s.value) && FIREBASE_API_KEY_FIELD_RE.test(text);
      if (webKey && this.added - this.configAt <= CONFIG_SPAN) continue;
      const before = this.hits.length;
      this.add(type, s.value, verified, text);
      if (webKey && this.hits.length > before) this.recentKeys.push({ hit: this.hits[before]!, at: this.added });
    }
  }

  private add(type: string, value: string, verified: boolean, text: string): void {
    const digest = crypto.createHash('sha256').update(value).digest('hex').slice(0, 16);
    const k = `${this.file}|${digest}`;
    if (this.seen.has(k)) return;
    this.seen.add(k);
    this.hits.push({ type, file: this.file, commit: this.commit, digest, value, verified, generated: isBuildOutputPath(this.file) || FRAMEWORK_DEV_KEY_RE.test(text) });
  }
}

/** Scan the history of the repository at `root`. Never throws. */
export async function scanGitHistory(root: string, opts: HistoryOptions = {}): Promise<HistoryResult> {
  const empty = (state: HistoryResult['state'], reason: string): HistoryResult => ({ findings: [], state, commits: 0, shallow: false, truncated: false, reason });
  if (historyDisabledByEnv()) return empty('disabled', 'Git history scan disabled (DEPLOYREADY_HISTORY=0).');
  const inside = await git(root, ['rev-parse', '--is-inside-work-tree']);
  if (!inside.ok || inside.out.trim() !== 'true') return empty('no-git', 'No git repository, so history was not scanned.');
  const head = await git(root, ['rev-parse', '--verify', 'HEAD']);
  if (!head.ok) return empty('no-git', 'The repository has no commits yet.');
  const shallow = (await git(root, ['rev-parse', '--is-shallow-repository'])).out.trim() === 'true';

  const maxCommits = opts.maxCommits ?? 3000;
  const maxBytes = opts.maxBytes ?? 48 * 1024 * 1024;
  const timeoutMs = opts.timeoutMs ?? 45_000;
  const parser = new HistoryParser();
  let bytes = 0;
  let truncated = false;
  let failed = '';

  await new Promise<void>((resolve) => {
    let child;
    try {
      child = spawn(
        'git',
        [...baseArgs(root), 'log', '--all', '-p', '-U0', '--no-color', '--no-ext-diff', '--no-renames', '--diff-filter=AM', `--max-count=${maxCommits + 1}`, '--format=%x01%h', '--relative', '--', '.', ...EXCLUDES],
        { env: GIT_ENV, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true },
      );
    } catch (e) {
      failed = (e as Error).message;
      resolve();
      return;
    }
    let tail = '';
    let settled = false;
    const end = (): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve();
    };
    const stop = (): void => {
      truncated = true;
      child.kill();
      end();
    };
    const timer = setTimeout(stop, timeoutMs);
    child.stdout.on('data', (d: Buffer) => {
      bytes += d.length;
      const chunk = tail + d.toString('utf8');
      const lines = chunk.split('\n');
      tail = lines.pop() ?? '';
      for (const l of lines) parser.feed(l.endsWith('\r') ? l.slice(0, -1) : l);
      if (parser.commits > maxCommits || bytes > maxBytes) stop();
    });
    child.on('error', (e) => {
      failed = e.message;
      end();
    });
    child.on('close', (code) => {
      if (tail) parser.feed(tail);
      if (code !== 0 && !truncated && !failed) failed = `git log exited with ${code}`;
      end();
    });
  });

  if (failed) return { ...empty('error', `Git history scan failed: ${failed}.`), shallow };
  const commits = Math.min(parser.commits, maxCommits);
  if (parser.commits > maxCommits) truncated = true;

  const findings: Finding[] = [];
  // A value that is still in a committed file at HEAD is the working-tree rule's finding (hardcoded-secret): report it once there, not again as history.
  const still = await valuesStillCommitted(root, parser.hits);
  const gone = parser.hits.filter((h) => !still.has(h.value));
  // One finding per (file, type); the newest commit that added it is the evidence, the count says how many more.
  const groups = new Map<string, { hit: Hit; count: number; real: boolean; verified: boolean }>();
  for (const h of gone) {
    const k = `${h.file}|${h.type}`;
    const g = groups.get(k);
    if (g) {
      g.count++;
      g.real ||= !h.generated;
      if (h.verified && !g.verified) {
        g.verified = true;
        g.hit = h;
      }
    } else groups.set(k, { hit: h, count: 1, real: !h.generated, verified: h.verified });
  }
  // Two kinds of secret removed from one file are two findings: tell their ids apart (one kind keeps the plain id).
  const perFile = new Map<string, number>();
  for (const { hit } of groups.values()) perFile.set(hit.file, (perFile.get(hit.file) ?? 0) + 1);
  const unique = (f: Finding, type: string): Finding => ((perFile.get(f.file as string) as number) > 1 ? { ...f, id: crypto.createHash('sha1').update(`${f.id}:${type}`).digest('hex').slice(0, 12) } : f);
  let i = 0;
  for (const { hit, count, real, verified } of groups.values()) {
    if (i++ >= MAX_FINDINGS) break;
    if (!real) {
      findings.push(
        unique(makeFinding({
          rule: 'secret-in-git-history',
          title: `Generated key found in committed build output in git history (${hit.file})`,
          severity: 'info',
          category: 'security',
          source: 'static',
          file: hit.file,
          owasp: 'A02:2025',
          cwe: 'CWE-540',
          description: `A ${hit.type.replace(/_/g, ' ')} was committed in build output or a framework dev-preview key (${hit.file}, commit ${hit.commit}). These values are regenerated per build, so they are not a deploy credential for any service. Committing build output is still untidy: add the folder to .gitignore and remove it from the repository.`,
          recommendation: 'Add the build output folder (.next, .nuxt, dist, ...) to .gitignore and git rm -r --cached it. No rotation is needed for per-build generated keys; if the file also held a real service credential, rotate that.',
          evidence: `commit ${hit.commit}  ${hit.file}  type=${hit.type}`,
        }), hit.type),
      );
      continue;
    }
    findings.push(
      unique(makeFinding({
        rule: 'secret-in-git-history',
        title: `${hit.type.replace(/_/g, ' ')} found in git history (no longer in the working tree)${verified ? '' : ' (shape not verified)'}`,
        severity: verified ? 'critical' : 'warning',
        category: 'security',
        source: 'static',
        file: hit.file,
        owasp: 'A02:2025',
        cwe: 'CWE-540',
        description: `A ${hit.type} was committed to ${hit.file} in commit ${hit.commit}${count > 1 ? ` (and ${count - 1} more value(s) of the same kind)` : ''} and later removed from the files, but it is still readable in git history by anyone who can clone or has ever cloned this repository.${verified ? '' : ' The value is secret-named but has no verified provider shape, so confirm by hand whether it is a real credential.'}`,
        recommendation: 'Rotate the credential now (assume it is compromised), then purge it from history with git filter-repo or BFG and force-push; deleting the file in a new commit does not remove it.',
        evidence: `commit ${hit.commit}  ${hit.file}  type=${hit.type}`,
      }), hit.type),
    );
  }
  if (groups.size > MAX_FINDINGS) {
    findings.push(makeNote({ rule: 'secret-in-git-history', title: `${groups.size - MAX_FINDINGS} more secret(s) in git history not listed`, category: 'security', source: 'static', description: `Only the first ${MAX_FINDINGS} are shown; rotate every credential that ever lived in this repository and purge its history.`, recommendation: 'Rotate every credential that ever lived in this repository, then purge its history.' }));
  }
  const parts: string[] = [`Git history: ${commits} commit(s) scanned`];
  if (shallow) parts.push('SHALLOW clone: older history was NOT scanned (fetch full history, e.g. fetch-depth: 0, to cover it)');
  if (truncated) parts.push(`stopped at the cap (${maxCommits} commits / ${Math.round(maxBytes / 1048576)} MB / ${Math.round(timeoutMs / 1000)} s); older history NOT scanned`);
  const reason = parts.join('; ') + '.';
  if (shallow || truncated) {
    findings.push(makeNote({ rule: 'secret-history-partial', title: 'Git history was only partly scanned', category: 'security', source: 'static', description: reason, recommendation: 'Fetch the full history (CI: fetch-depth: 0) or raise the limit, and re-run, so older commits are scanned too.' }));
  }
  return { findings, state: 'scanned', commits, shallow, truncated, reason };
}
