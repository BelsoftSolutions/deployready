/**
 * `deployready feedback [finding-id] [--type fp|missed|bug] [--print] [--open]`
 * Builds a redacted GitHub issue body and a pre-filled issue URL. It never sends anything itself and only
 * opens a browser with --open. Repo-relative paths only; the code excerpt goes through redact().
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { spawn } from 'child_process';
import type { Command } from 'commander';
import { openerFor } from '../utils/openBrowser';
import { Orchestrator } from '../core/Orchestrator';
import { PLACEHOLDER, redact } from '../utils/redact';
import { getVersion } from '../utils/version';
import { logger, setQuiet } from '../utils/logger';
import type { Finding, ScanReport } from '../types';

export type FeedbackType = 'fp' | 'missed' | 'bug';
export const ISSUES_URL = 'https://github.com/BelsoftSolutions/deployready/issues/new';
export const MAX_BODY = 6000;
export const MAX_EXCERPT_LINES = 5;
const MAX_LINE_CHARS = 200;
const TEMPLATES: Record<FeedbackType, { file: string; label: string }> = {
  fp: { file: 'false-positive.yml', label: 'False positive' },
  missed: { file: 'missed-issue.yml', label: 'Missed issue' },
  bug: { file: 'bug.yml', label: 'Bug' },
};

/** Up to 5 redacted lines around `line`, read from a file that must sit inside `root`. Never throws. */
export function excerptFor(root: string, file: string | undefined, line: number | undefined): string {
  if (!file) return '';
  try {
    const abs = path.resolve(root, file);
    const rel = path.relative(path.resolve(root), abs);
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return '';
    const lines = fs.readFileSync(abs, 'utf8').split(/\r?\n/);
    const at = Math.min(Math.max((line ?? 1) - 1, 0), Math.max(lines.length - 1, 0));
    const start = Math.max(0, Math.min(at - 2, lines.length - MAX_EXCERPT_LINES));
    // Redact the WHOLE lines first, then shorten them: cutting a line first can cut a key in half (a JWT without its
    // signature), and a half key no longer matches any secret shape, so it would be printed as is (0.8.0 bug).
    const text = redact(lines.slice(start, start + MAX_EXCERPT_LINES).join('\n'))
      .split('\n')
      .map((l) => (l.length > MAX_LINE_CHARS ? `${l.slice(0, MAX_LINE_CHARS)} …` : l))
      .join('\n');
    return scrubResidue(scrubPaths(text, root));
  } catch {
    return '';
  }
}

/** A JWT, or the start of one (header and payload are base64url JSON, so they begin with `eyJ`). */
const JWT_FRAGMENT_RE = /eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*){0,2}/g;
/** A long unbroken run of key-like characters (40+), e.g. a key whose surrounding text did not match a known shape. */
const LONG_TOKEN_RE = /(?<![A-Za-z0-9_\-+/=])[A-Za-z0-9_\-+/=]{40,}(?![A-Za-z0-9_\-+/=])/g;

/**
 * Last line of defence for text that is about to leave the machine (printed, or put into an issue URL): mask any JWT
 * or JWT fragment, and any long random-looking token, even when the shape-based redaction did not recognise it.
 * Public keys are masked too: a feedback issue never needs the value of a key.
 */
export function scrubResidue(text: string): string {
  return text
    .replace(JWT_FRAGMENT_RE, PLACEHOLDER)
    .replace(LONG_TOKEN_RE, (t) => (/[0-9]/.test(t) && /[A-Za-z]/.test(t) && !/^[a-f0-9]{40}$/i.test(t) ? PLACEHOLDER : t));
}

/** Remove the project root, the home directory and the user name from text (any slash style). */
export function scrubPaths(text: string, root: string): string {
  let out = text;
  const strip = (p: string, repl: string): void => {
    if (!p || p.length < 3) return;
    for (const v of new Set([p, p.replace(/\\/g, '/'), p.replace(/\//g, '\\')])) out = out.split(v).join(repl);
  };
  strip(path.resolve(root), '.');
  strip(os.homedir(), '~');
  return out;
}

export interface FeedbackInput {
  type: FeedbackType;
  report?: Pick<ScanReport, 'stack' | 'target'>;
  finding?: Finding;
  root: string;
}

export function buildFeedback(i: FeedbackInput): { title: string; body: string; url: string; template: string } {
  const f = i.finding;
  const ext = f?.file ? path.extname(f.file) || '(none)' : '(unknown)';
  const excerpt = f ? excerptFor(i.root, f.file, f.line) : '';
  const stack = i.report ? `${i.report.stack.stack} / ${i.report.stack.language}` : '(unknown)';
  const what = i.type === 'fp' ? 'False positive: the finding is wrong' : i.type === 'missed' ? 'Missed issue: DeployReady did not flag a real problem' : 'Bug';
  const fence = '```';
  let body = [
    `**Type:** ${what}`,
    `**DeployReady:** ${getVersion()}`,
    `**OS:** ${process.platform} (${os.release()}), Node ${process.versions.node}`,
    `**Stack guess:** ${stack}`,
    `**Rule:** ${f?.rule ?? '(none)'}`,
    `**Severity:** ${f?.severity ?? '(none)'}`,
    `**File extension:** ${ext}`,
    '',
    `**Code excerpt** (at most ${MAX_EXCERPT_LINES} lines, secrets redacted, check it before you post):`,
    excerpt ? `${fence}\n${excerpt}\n${fence}` : '(none; paste a minimal sample, never real secrets)',
    '',
    '**What I expected / what happened:** (please fill in)',
  ].join('\n');
  if (body.length > MAX_BODY) body = `${body.slice(0, MAX_BODY - 40)}\n… (truncated to ${MAX_BODY} characters)`;
  body = scrubResidue(body);

  const template = TEMPLATES[i.type].file;
  const title = `${TEMPLATES[i.type].label}${f ? `: ${f.rule}` : ''}`;
  const params = new URLSearchParams({ template, title, version: getVersion() });
  if (f) params.set('rule_id', f.rule);
  if (excerpt) params.set('sample', scrubResidue(excerpt.slice(0, 1200)));
  return { title, body, template, url: `${ISSUES_URL}?${params.toString()}` };
}

/** Open the issue URL with the OS opener (no shell; only our own issues URL is ever passed). */
function openIssue(url: string): void {
  if (!url.startsWith(`${ISSUES_URL}?`)) return;
  try {
    const { cmd, args } = openerFor(url);
    const child = spawn(cmd, args, { shell: false, detached: true, stdio: 'ignore', windowsHide: true });
    child.on('error', () => undefined);
    child.unref();
  } catch {
    /* opening is a convenience */
  }
}

async function quietScan(path_: string): Promise<ScanReport> {
  const original = process.stderr.write.bind(process.stderr);
  process.stderr.write = (() => true) as typeof process.stderr.write;
  setQuiet(true);
  try {
    return await Orchestrator.analyze(path_, { yes: true, noDynamic: true, noAi: true, json: true, engines: { offline: true } });
  } finally {
    process.stderr.write = original;
    setQuiet(false);
  }
}

export function registerFeedback(program: Command): void {
  program
    .command('feedback')
    .description('Build a redacted GitHub issue for a false positive, a missed issue or a bug. Prints it; sends nothing')
    .argument('[finding-id]', 'id of the finding (or a unique prefix); runs a quick offline scan to find it')
    .argument('[path]', 'path to the project', '.')
    .option('--type <type>', 'fp (false positive), missed (missed issue) or bug; default: fp with a finding id, else missed')
    .option('--print', 'print only (the default; nothing is ever sent or opened without --open)', false)
    .option('--open', 'open the pre-filled issue in your browser', false)
    .action(async (findingId: string | undefined, target: string, opts: { type?: string; print?: boolean; open?: boolean }) => {
      try {
        const type = (opts.type ?? (findingId ? 'fp' : 'missed')) as FeedbackType;
        if (!(type in TEMPLATES)) throw new Error('--type must be fp, missed or bug.');
        let report: ScanReport | undefined;
        let finding: Finding | undefined;
        if (findingId) {
          report = await quietScan(target);
          const m = report.findings.filter((x) => x.id === findingId || x.id.startsWith(findingId));
          if (m.length !== 1) throw new Error(m.length ? `"${findingId}" matches ${m.length} findings; use a longer id.` : `No finding with id "${findingId}". Ids are shown in the HTML and JSON reports.`);
          finding = m[0];
        }
        const root = report?.target ?? target;
        const fb = buildFeedback({ type, report, finding, root });
        console.log(fb.body);
        console.log('\nOpen this pre-filled issue (nothing was sent):');
        console.log(fb.url);
        if (opts.open) {
          openIssue(fb.url);
        }
      } catch (err) {
        logger.error((err as Error).message || 'Unexpected error.');
        process.exitCode = 1;
      }
    });
}
