/**
 * `deployready analyze --fix`: after the scan, apply deterministic fixes, then re-scan and report the new score.
 */
import inquirer from 'inquirer';
import { Orchestrator } from '../core/Orchestrator';
import type { AnalyzeOptions } from '../core/Orchestrator';
import { logger } from '../utils/logger';
import { applySafeFixes, fixableFindings } from './fixes';
import type { SafeFixResult } from './fixes';
import type { Finding, ScanReport } from '../types';
import { buildFixPrompt } from '../agent/fixPrompt';
import { withRelease } from '../core/releaseState';

export interface AnalyzeFixOutcome {
  /** The report to gate and print: the re-scan if anything was applied, else the original. */
  report: ScanReport;
  fix: SafeFixResult & {
    scoreBefore: number;
    scoreAfter: number;
    declined?: boolean;
    /** Ids of applied fixes whose finding (same rule + file) the re-scan no longer reports. */
    verifiedFixed?: string[];
    /** Applied changes that did NOT clear their finding, with why and the paste-ready fix prompt. */
    notFixed?: { id: string; rule: string; file?: string; reason: string; fixPrompt: string }[];
  };
}

const keyOf = (f: Pick<Finding, 'rule' | 'file' | 'line'>): string => `${f.rule}\u0000${f.file ?? ''}\u0000${f.line ?? ''}`;

/** Why a finding is still there after its fix ran, in plain words. */
function stillReason(left: Finding, change: string): string {
  if (/history/i.test(left.title)) {
    return 'the file is now untracked and ignored, but earlier commits still contain it: rotate any real secret it ever held and purge the history (git filter-repo)';
  }
  if (/committed to git/i.test(left.title)) {
    return `it is still tracked by git (${change.trim() || 'git rm --cached did not run'}); run \`git rm --cached -- ${left.file ?? '<file>'}\` in the repository that tracks it, then commit`;
  }
  return 'the re-scan still reports it';
}

export async function runAnalyzeFix(
  target: string,
  report: ScanReport,
  analyzeOpts: AnalyzeOptions,
  cli: { yes?: boolean; json?: boolean; fixSource?: boolean },
): Promise<AnalyzeFixOutcome> {
  const noop = (extra: { declined?: boolean } = {}): AnalyzeFixOutcome => ({
    report,
    fix: { applied: [], skipped: [], scoreBefore: report.score, scoreAfter: report.score, ...extra },
  });

  const fixable = fixableFindings(report.findings, { source: Boolean(cli.fixSource) });
  if (fixable.length === 0) {
    const sourceFixable = fixableFindings(report.findings).length;
    logger.info(
      sourceFixable > 0
        ? `--fix: no safe automatic fixes available without editing application source (${sourceFixable} line-level fix(es) exist: add --fix-source to apply them, each with a backup).`
        : '--fix: no safe automatic fixes available.',
    );
    return noop();
  }

  // --yes / --json apply without asking; otherwise ask once (and never block a non-TTY run).
  if (!cli.yes && !cli.json) {
    let approved = false;
    if (process.stdin.isTTY) {
      ({ ok: approved } = await inquirer.prompt<{ ok: boolean }>([
        {
          type: 'confirm',
          name: 'ok',
          message: `Apply ${fixable.length} safe automatic fix${fixable.length === 1 ? '' : 'es'}? (a backup is created for each change)`,
          default: true,
        },
      ]));
    } else {
      logger.warn('--fix: not a terminal and --yes not given, so no changes were made.');
    }
    if (!approved) return noop({ declined: true });
  }

  const result = await applySafeFixes(target, fixable, { source: Boolean(cli.fixSource) });
  for (const s of result.skipped) logger.warn(`Skipped: ${s.title}: ${s.message}`);
  for (const t of result.tests ?? []) logger.success(`Regression test written: ${t} (edit freely)`);
  for (const n of result.testNotes ?? []) logger.info(`--fix: ${n}`);

  if (result.applied.length === 0) {
    return { report, fix: { ...result, scoreBefore: report.score, scoreAfter: report.score } };
  }

  const rescanned = await Orchestrator.analyze(target, {
    ...analyzeOpts,
    yes: true, // consent was already given for this run
    json: true, // the first scan printed the findings; only the new score is reported below
    noAi: true,
    open: false,
  });
  // "Fixed" is only printed when the re-scan no longer reports that finding (same rule + file).
  const leftBy = new Map(rescanned.findings.map((f) => [keyOf(f), f] as const));
  const verifiedFixed: string[] = [];
  const notFixed: NonNullable<AnalyzeFixOutcome['fix']['notFixed']> = [];
  for (const a of result.applied) {
    const where = `${a.file ?? ''}${a.line ? ':' + a.line : ''}`;
    const left = leftBy.get(keyOf(a));
    if (!left) {
      verifiedFixed.push(a.id);
      logger.success(`Fixed: ${a.title} (${where}); re-scan no longer reports it; backup: ${a.backup ?? 'none'}`);
      if (a.message) logger.info(`  ${a.message}`);
      continue;
    }
    const original = fixable.find((f) => f.id === a.id) ?? left;
    const reason = stillReason(left, a.message);
    notFixed.push({ id: a.id, rule: a.rule, file: a.file, reason, fixPrompt: buildFixPrompt(original) });
    logger.warn(`Not fixed: ${a.title} (${where}): ${reason}.`);
    logger.info(`  Changes made: ${a.message}`);
    logger.info(`  Ask your coding agent:\n${buildFixPrompt(original).split('\n').map((l) => '    ' + l).join('\n')}`);
  }
  logger.info(
    `Re-scanned after ${result.applied.length} change(s): ${verifiedFixed.length} verified fixed, ${notFixed.length} not fixed; score ${report.score} -> ${rescanned.score}${rescanned.score === report.score ? ' (unchanged: the findings above are still open)' : ''}.`,
  );
  const fixedVerified = verifiedFixed.length;
  const verified = rescanned.release
    ? withRelease(rescanned, { policy: rescanned.release.policy, policyWarnings: rescanned.release.policyWarnings, verification: { fixedVerified, fixedUnverified: 0 } })
    : rescanned;
  return { report: verified, fix: { ...result, scoreBefore: report.score, scoreAfter: rescanned.score, verifiedFixed, notFixed } };
}
