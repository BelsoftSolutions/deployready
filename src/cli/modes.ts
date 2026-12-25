/**
 * Guided modes for the bare `deployready [path]` command:
 *   quick (default)  static analysis + secrets, offline, no AI, no live checks; a ~15 line summary
 *   --deep           the `analyze` defaults plus live checks, asking before anything touches the network
 *   --ci             pipeline preset: no prompts, no colour, SARIF file, baseline honoured, exit 2 when blocked
 * `deployready analyze` keeps every flag and behaviour it had; these modes only add presets on top of it.
 */
import * as fs from 'fs';
import * as path from 'path';
import chalk from 'chalk';
import inquirer from 'inquirer';
import { Orchestrator, type AnalyzeOptions } from '../core/Orchestrator';
import { isNonScored } from '../analysis/ScoreCalculator';
import {
  parseBaseline,
  compareToBaseline,
  describeComparison,
  EXIT,
  gatedFindings,
  resolveFailOn,
  shouldFail,
  summarize,
} from '../core/CiGate';
import { parseReleasePolicy, withRelease } from '../core/releaseState';
import { toSarif } from '../ui/Sarif';
import { renderQuickSummary } from '../ui/QuickSummary';
import { logger, setQuiet } from '../utils/logger';
import { getVersion } from '../utils/version';
import type { Finding, ScanReport, Severity } from '../types';
import { hint } from '../utils/selfCommand';

export type Mode = 'quick' | 'deep' | 'ci';

export interface ModeOptions {
  all?: boolean;
  deep?: boolean;
  ci?: boolean;
  yes?: boolean;
  offline?: boolean;
  baseline?: string;
  sarif?: string;
  exclude?: string[];
  /** --fail-on: the severity gate. --ci defaults it to `critical`; `none` opts out. */
  failOn?: string;
}

/** How many findings the quick summary lists. */
export const QUICK_TOP = 5;

/**
 * Warning rules the quick summary hides unless `--all` is given, because their measured precision on
 * real AI-built apps is below ~75%. Findings carry no confidence field yet, so this table stands in for it.
 * TODO: revisit from the realapps benchmark (internal repo realapps/RESULTS.md, per-rule warning precision)
 * at the 0.8.0 checkpoint; a rule leaves this table once its warnings reach >= 75% precision.
 */
export const QUICK_HIDDEN_RULES: string[] = ['unscoped-list-query', 'possible-hardcoded-secret', 'xss-sink'];

const ORDER: Severity[] = ['critical', 'warning', 'info'];

/** Pick the findings the quick summary lists, and count the counted findings it leaves out. */
export function selectQuickFindings(findings: Finding[], o: { all: boolean }): { shown: Finding[]; hidden: number } {
  const counted = findings.filter((f) => !isNonScored(f) && !f.guessed);
  const sorted = ORDER.flatMap((sev) => counted.filter((f) => f.severity === sev));
  if (o.all) return { shown: sorted, hidden: 0 };
  const eligible = sorted.filter((f) => f.severity === 'critical' || (f.severity === 'warning' && !QUICK_HIDDEN_RULES.includes(f.rule)));
  const shown = eligible.slice(0, QUICK_TOP);
  return { shown, hidden: counted.length - shown.length };
}

export function pickMode(o: ModeOptions): Mode {
  if (o.deep && o.ci) throw new Error('Choose one of --deep or --ci, not both: --deep is for you at a keyboard, --ci is for pipelines.');
  return o.ci ? 'ci' : o.deep ? 'deep' : 'quick';
}

// ---- --deep consent ------------------------------------------------------------------------

type DeepConfirm = () => Promise<boolean>;
let deepConfirmOverride: DeepConfirm | undefined;
/** Tests inject the answer; undefined restores the real prompt. */
export function setDeepConfirm(fn: DeepConfirm | undefined): void {
  deepConfirmOverride = fn;
}

async function confirmDeep(): Promise<boolean> {
  if (deepConfirmOverride) return deepConfirmOverride();
  // No terminal to ask on: the answer is no (offline, no live checks). --yes is the explicit way to say yes.
  if (!process.stdin.isTTY || process.env.CI) return false;
  const { ok } = await inquirer.prompt<{ ok: boolean }>([
    {
      type: 'confirm',
      name: 'ok',
      message: 'Deep mode may contact the npm/OSV/PyPI advisory databases (package names and versions only, never source code) and test a local server it finds. Continue?',
      default: false,
    },
  ]);
  return ok;
}

// ---- options per mode ----------------------------------------------------------------------

export function buildModeAnalyzeOptions(mode: Mode, o: ModeOptions, networkApproved = false): AnalyzeOptions {
  const exclude = o.exclude ?? [];
  if (mode === 'ci') {
    return { yes: true, noDynamic: true, noAi: true, json: true, exclude, engines: { offline: Boolean(o.offline) } };
  }
  if (mode === 'deep') {
    // The analyze defaults. --yes never turns on external AI (allowExternalAi), write probes or aggressive tests.
    return {
      yes: Boolean(o.yes),
      noDynamic: !(o.yes || networkApproved),
      noAi: false,
      exclude,
      engines: { offline: !(o.yes || networkApproved) },
    };
  }
  return { yes: true, noDynamic: true, noAi: true, json: true, exclude, engines: { offline: true } };
}

// ---- running -------------------------------------------------------------------------------

/** Run the scan with the progress spinner and info chatter off; warnings and errors still reach stderr. */
async function quietly<T>(fn: () => Promise<T>): Promise<T> {
  const original = process.stderr.write.bind(process.stderr);
  const kept: string[] = [];
  process.stderr.write = ((chunk: unknown): boolean => {
    const s = typeof chunk === 'string' ? chunk : Buffer.from(chunk as Uint8Array).toString('utf8');
    for (const line of s.split(/\r?\n/)) if (/[⚠✗]/.test(line)) kept.push(line);
    return true;
  }) as typeof process.stderr.write;
  setQuiet(true);
  try {
    return await fn();
  } finally {
    process.stderr.write = original;
    setQuiet(false);
    for (const line of kept) console.error(line);
  }
}

function offlineNote(report: ScanReport, mode: Mode): string[] {
  const skipped = (report.engineRuns ?? []).some((r) => r.status === 'skipped' && /--offline/.test(r.reason ?? ''));
  if (!skipped) return [];
  return [mode === 'quick' ? hint('dependency audit skipped: offline quick mode, run `deployready --deep`') : 'dependency audit skipped: --offline'];
}

/** Gate for the modes: exit 2 when the release is blocked or cannot be judged. */
export function modeExitCode(report: Pick<ScanReport, 'release'>): number {
  const s = report.release?.state;
  return s === 'not-ready' || s === 'insufficient-evidence' ? EXIT.GATE : EXIT.OK;
}

function applyBaseline(report: ScanReport, file: string | undefined, notes: string[]): { report: ScanReport; gated: ScanReport['summary'] } {
  if (!file || !fs.existsSync(file)) return { report, gated: report.summary };
  const baseline = parseBaseline(fs.readFileSync(file, 'utf8'));
  const cmp = compareToBaseline(report.findings, baseline, { root: report.target });
  notes.push(...cmp.warnings, ...describeComparison(cmp).slice(0, 1));
  return {
    report: withRelease(report, {
      policy: report.release?.policy ?? parseReleasePolicy(undefined).policy,
      policyWarnings: report.release?.policyWarnings,
      accepted: cmp.known,
    }),
    gated: summarize(gatedFindings(cmp)),
  };
}

export async function runMode(target: string, o: ModeOptions): Promise<void> {
  const mode = pickMode(o);
  let networkApproved = false;
  if (mode === 'deep' && !o.yes) networkApproved = await confirmDeep();
  const analyzeOpts = buildModeAnalyzeOptions(mode, o, networkApproved);

  const colorLevel = chalk.level;
  if (mode === 'ci') chalk.level = 0;
  try {
    let report = mode === 'deep' ? await Orchestrator.analyze(target, analyzeOpts) : await quietly(() => Orchestrator.analyze(target, analyzeOpts));
    const notes: string[] = [];

    const baselineFile = o.baseline ?? (mode === 'ci' ? path.join(report.target, '.deployready-baseline.json') : undefined);
    const based = applyBaseline(report, baselineFile, mode === 'deep' ? [] : notes);
    report = based.report;

    const sarifFile = o.sarif ?? (mode === 'ci' ? 'deployready.sarif' : undefined);
    if (sarifFile) {
      fs.writeFileSync(sarifFile, JSON.stringify(toSarif(report, getVersion()), null, 2) + '\n');
      if (mode !== 'deep') notes.push(`SARIF written to ${sarifFile}`);
      else logger.success(`Wrote SARIF report to ${sarifFile}`);
    }

    if (mode !== 'deep') {
      const sel = selectQuickFindings(report.findings, { all: Boolean(o.all) });
      const lines = renderQuickSummary(report, {
        ...sel,
        all: Boolean(o.all),
        notes: [...offlineNote(report, mode), ...notes],
        mode: mode === 'ci' ? 'CI scan' : 'quick scan',
        notDone: mode === 'ci' ? 'no live checks, no AI' : undefined,
      });
      console.log(lines.join('\n'));
    }
    // --ci gates on confirmed criticals (new ones, when a baseline is in play) unless `--fail-on none` opts out.
    // quick/deep keep their release-state exit code; an explicit --fail-on adds the severity gate.
    const { failOn, explicit } = resolveFailOn(o.failOn, { ci: mode === 'ci' });
    let code: number = EXIT.OK;
    if (shouldFail(based.gated, failOn)) code = EXIT.GATE;
    else if (!(explicit && failOn === 'none' && mode === 'ci')) code = modeExitCode(report);
    if (code !== EXIT.OK) process.exitCode = code;
  } finally {
    chalk.level = colorLevel;
  }
}
