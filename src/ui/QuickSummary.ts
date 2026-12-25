/**
 * The short terminal summary printed by the default (quick) mode: what ran, what did not, the
 * release state, the counts, the top findings one per line, and the exact next command.
 * Pure: returns lines, the caller prints them.
 */
import chalk from 'chalk';
import { releaseLabel } from '../core/releaseState';
import { sanitizeFinding } from './sanitize';
import type { Finding, ReleaseState, ScanReport } from '../types';
import { hint } from '../utils/selfCommand';

export interface QuickSummaryInput {
  shown: Finding[];
  /** Counted findings that are not listed (printed as "N more hidden, use --all"). */
  hidden: number;
  all: boolean;
  /** Extra one-line notes, e.g. the offline dependency skip. */
  notes: string[];
  /** Mode label for the header; default "quick scan". */
  mode?: string;
  /** Override the "what it will NOT do" clause. */
  notDone?: string;
}

const NOT_DONE = 'no live checks, no AI, no network calls';

const STATE_COLOR: Record<ReleaseState, (s: string) => string> = {
  ready: chalk.green.bold,
  'ready-with-accepted-risks': chalk.green.bold,
  'review-required': chalk.yellow.bold,
  'not-ready': chalk.red.bold,
  'insufficient-evidence': chalk.red.bold,
};

const clip = (s: string, n: number): string => (s.length > n ? s.slice(0, n - 1) + '…' : s);

/** `file:line  rule  message`; live findings fall back to the endpoint. */
export function findingLine(raw: Finding): string {
  const f = sanitizeFinding(raw);
  const where = f.file ? (f.line ? `${f.file}:${f.line}` : f.file) : f.endpoint ?? '(project)';
  return `  ${where}  ${f.rule}  ${clip(f.title.replace(/\s+/g, ' '), 100)}`;
}

/** The one command to run next. */
export function nextCommand(report: Pick<ScanReport, 'summary'>): string {
  return report.summary.critical + report.summary.warning > 0 ? hint('deployready analyze --fix') : hint('deployready --deep');
}

export function renderQuickSummary(report: ScanReport, input: QuickSummaryInput): string[] {
  const { summary, release } = report;
  const lines: string[] = [];
  lines.push(`DeployReady ${input.mode ?? 'quick scan'}: static analysis + secrets. Will NOT do: ${input.notDone ?? NOT_DONE}.`);
  if (release) {
    const label = releaseLabel(release);
    const reason = release.reasons[0] ? ` (${clip(release.reasons[0], 80)})` : '';
    lines.push(`Release state: ${STATE_COLOR[release.state](label)}${reason}`);
  }
  lines.push(`Findings: ${summary.critical} critical, ${summary.warning} warning, ${summary.info} info`);
  for (const f of input.shown) lines.push(findingLine(f));
  if (input.hidden > 0) lines.push(`  ${input.hidden} more hidden, use --all`);
  for (const n of input.notes) lines.push(`Note: ${n}`);
  lines.push(`Next: ${nextCommand(report)}`);
  return lines;
}
