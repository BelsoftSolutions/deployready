/**
 * Pretty-prints the scan report to the terminal with severity badges, grouped
 * counts, and the production-readiness score. Findings carry redacted evidence, and
 * every entry point re-redacts (sanitize.ts) as a last guard.
 */
import chalk from 'chalk';
import { isNote, isNonScored, isUnverified } from '../analysis/ScoreCalculator';
import type { Finding, Proof, ReleaseState, ScanReport, Severity } from '../types';
import { SCORE_DISCLAIMER } from '../core/releaseState';
import { coverageSymbol } from '../core/coverage';
import { sanitizeFinding, sanitizeProof, sanitizeReport } from './sanitize';
import { contextFromReport, explainFinding, fixToPlain } from '../analysis/explain';
import type { ExplainContext } from '../analysis/explain';
import { COMMON_PATH_TITLE, OUTCOME_LABEL, capLine, commonPathReport, controlLine, guessedFindings, isGuessed } from './commonPathSection';

const BADGE: Record<Severity, string> = {
  critical: chalk.red.bold('CRITICAL'),
  warning: chalk.yellow.bold('WARNING'),
  info: chalk.blue.bold('INFO'),
};

const HEADER: Record<Severity, (s: string) => string> = {
  critical: (s) => chalk.red.bold(s),
  warning: (s) => chalk.yellow.bold(s),
  info: (s) => chalk.blue.bold(s),
};

export interface DisplayOptions {
  /** Show the step-by-step fix and verify line for every finding, not only criticals. */
  fixes?: boolean;
}

const DEP_COLLAPSE_OVER = 5;
const DEP_LINES = 8;

export class IssuePresenter {
  /** Stack context and options of the report being printed, so every finding picks the same fix variant. */
  private static ctx: ExplainContext = {};
  private static showAllFixes = false;

  static display(raw: ScanReport, opts: DisplayOptions = {}): void {
    const report = sanitizeReport(raw);
    IssuePresenter.ctx = contextFromReport(report);
    IssuePresenter.showAllFixes = opts.fixes === true;
    const bar = '━'.repeat(48);
    console.log('\n' + bar);
    console.log('  ' + chalk.bold('DeployReady Scan Results'));
    console.log('  ' + chalk.bold(`Production Readiness Score: ${scoreColor(report.score)}/100`));
    console.log(chalk.gray(`  ${SCORE_DISCLAIMER}`));
    if (report.release) console.log('  ' + RELEASE_COLOR[report.release.state](report.release.line));
    console.log(`  Stack: ${report.stack.stack} (${report.stack.language})  ·  Files: ${report.graph.fileCount}  ·  Routes: ${report.graph.routes.length}`);
    console.log(bar + '\n');

    if (report.aiSummary) {
      console.log(chalk.cyan('🤖 AI Summary (unverified)'));
      console.log('  ' + report.aiSummary.replace(/\n/g, '\n  ') + '\n');
    }

    for (const sev of ['critical', 'warning', 'info'] as Severity[]) {
      const group = report.findings.filter((f) => f.severity === sev && !isNonScored(f) && !isGuessed(f));
      if (!group.length) continue;
      console.log(HEADER[sev](`${icon(sev)} ${sev.toUpperCase()} (${group.length})`));
      // Dependency advisories come last and, when numerous, collapse to one line per package (the JSON report keeps every row).
      const deps = group.filter((f) => f.rule === 'dependency-vulnerability');
      const rest = deps.length > DEP_COLLAPSE_OVER ? group.filter((f) => f.rule !== 'dependency-vulnerability') : group;
      rest.forEach((f, i) => IssuePresenter.printFinding(f, i + 1));
      if (rest.length < group.length) IssuePresenter.printDependencySummary(deps);
      console.log('');
    }

    const suggestions = report.findings.filter(isUnverified);
    const notes = report.findings.filter(isNote);
    if (suggestions.length) {
      console.log(chalk.magenta.bold(`🤖 AI SUGGESTIONS (unverified, not scored) (${suggestions.length})`));
      suggestions.forEach((f, i) => IssuePresenter.printFinding(f, i + 1));
      console.log('');
    }

    if (notes.length) {
      console.log(chalk.gray.bold(`ℹ️  NOTES (not scored) (${notes.length})`));
      notes.forEach((f, i) => IssuePresenter.printFinding(f, i + 1));
      console.log('');
    }

    IssuePresenter.printCommonPaths(report);
    IssuePresenter.printCoverage(report);

    if (report.summary.total === 0 && suggestions.length === 0 && notes.length === 0) {
      console.log(chalk.green('✓ No issues detected in the areas tested. Keep validating in CI.\n'));
    } else {
      console.log(
        chalk.bold(
          `Summary: ${report.summary.critical} critical, ${report.summary.warning} warnings, ${report.summary.info} info`,
        ) + '\n',
      );
      if (suggestions.length) {
        console.log(chalk.magenta(`${suggestions.length} AI suggestions (unverified, not scored)\n`));
      }
      if (notes.length) console.log(chalk.gray(`${notes.length} notes (not scored)\n`));
    }
  }

  /** One line per vulnerable package instead of one block per advisory. */
  private static printDependencySummary(deps: Finding[]): void {
    const byPkg = new Map<string, Finding[]>();
    for (const f of deps) {
      const pkg = f.title.split(':')[0]!.trim();
      byPkg.set(pkg, [...(byPkg.get(pkg) ?? []), f]);
    }
    console.log(`  ${deps.length} dependency advisories in ${byPkg.size} packages (full list: --json, --export or --html):`);
    for (const [pkg, list] of [...byPkg].slice(0, DEP_LINES)) console.log(`    - ${pkg}: ${list.length} advisor${list.length === 1 ? 'y' : 'ies'}`);
    if (byPkg.size > DEP_LINES) console.log(`    ... and ${byPkg.size - DEP_LINES} more packages`);
  }

  /** Areas that did not pass, with the reason: a skipped or crashed check is never shown as clean. */
  private static printCoverage(report: ScanReport): void {
    // Optional areas that simply did not run are already in the release line; list what matters.
    const gaps = (report.coverage ?? []).filter(
      (a) => a.state === 'failed' || a.state === 'inconclusive' || (a.state === 'untested' && (a.mandatory || a.requested)),
    );
    if (!gaps.length) return;
    console.log(chalk.bold('Coverage gaps (errored, required but not run, or not conclusive):'));
    for (const a of gaps) {
      const paint = a.state === 'failed' ? chalk.red : a.mandatory ? chalk.yellow : chalk.gray;
      console.log(paint(`  ${a.label} ${coverageSymbol(a.state)}${a.mandatory ? ' (required)' : ''}: ${a.reason}`));
    }
    console.log('');
  }

  private static printCommonPaths(report: ScanReport): void {
    const cp = commonPathReport(report);
    if (!cp) return;
    const guessed = guessedFindings(report.findings);
    console.log(chalk.cyan.bold(`🔎 ${COMMON_PATH_TITLE}`));
    console.log(chalk.gray(`  Target ${cp.target}; ${controlLine(cp)}; ${capLine(cp)}.`));
    console.log(chalk.gray('  Guessed findings count in the summary and score at their capped severity.'));
    if (guessed.length) {
      console.log(`  Guessed findings (${guessed.length}):`);
      guessed.forEach((f, i) => IssuePresenter.printFinding(f, i + 1));
    } else {
      console.log('  No guessed path was proven exposed.');
    }
    console.log(`  Requested paths (${cp.probed.length}):`);
    for (const p of cp.probed) {
      const label = OUTCOME_LABEL[p.outcome].padEnd(10);
      console.log(chalk.gray(`    ${label} GET ${p.path} -> ${p.status ?? 'no response'}  ${p.reason}`));
    }
    if (cp.covered?.length) console.log(chalk.gray(`  Covered by the normal scan, not requested again: ${cp.covered.join(', ')}`));
    if (cp.aborted) console.log(chalk.yellow(`  Aborted: ${cp.aborted}`));
    console.log('');
  }

  private static printFinding(raw: Finding, n: number): void {
    const f = sanitizeFinding(raw);
    const loc = f.endpoint ?? (f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : '');
    const refs = [f.owasp, f.cwe].filter(Boolean).join(' ');
    console.log(`  ${n}. ${f.title}${loc ? chalk.gray(`  — ${loc}`) : ''}`);
    const badge = isUnverified(f) ? chalk.magenta.bold('UNVERIFIED') : isNote(f) ? chalk.gray.bold('NOTE') : BADGE[f.severity];
    if (refs || isUnverified(f) || isNote(f)) console.log(chalk.gray(`     ${refs ? `${refs}  ·  ` : ''}${badge} ${chalk.gray(`[${f.source}]`)}`));
    if (isNonScored(f) && f.description) console.log(chalk.gray(`     ${f.description}`));
    if (f.evidence) console.log(chalk.gray(`     evidence: ${f.evidence}`));
    if (f.proof) for (const line of IssuePresenter.proofLines(f.proof)) console.log(chalk.gray(`     ${line}`));
    console.log(chalk.gray(`     fix: ${f.recommendation}`));
    IssuePresenter.printExplanation(f);
  }

  /** `Why it matters` for every scored finding; the code-level fix and verify step for criticals (or all with `fixes`). */
  private static printExplanation(f: Finding): void {
    if (isNonScored(f)) return;
    const x = explainFinding(f, IssuePresenter.ctx);
    console.log(`     ${chalk.bold('Why it matters:')} ${x.whatCanHappen}`);
    if (f.severity !== 'critical' && !IssuePresenter.showAllFixes) return;
    console.log(`     ${chalk.bold('How to fix:')}`);
    for (const line of fixToPlain(x.fix).split('\n')) console.log(chalk.gray(`       ${line}`));
    console.log(`     ${chalk.bold('Verify:')} ${x.verify}`);
  }

  /** Plain-text lines for a finding's proof (already redacted at creation). */
  static proofLines(raw: Proof): string[] {
    const p = sanitizeProof(raw);
    const out = [`proof: ${p.request}`];
    if (p.status !== undefined) out.push(`  -> HTTP ${p.status}`);
    if (p.response) out.push(`  response: ${p.response.replace(/\s*\n\s*/g, ' ')}`);
    if (p.control) out.push(`  control: ${p.control}`);
    return out;
  }
}

const RELEASE_COLOR: Record<ReleaseState, (s: string) => string> = {
  ready: (s) => chalk.green.bold(s),
  'ready-with-accepted-risks': (s) => chalk.green(s),
  'review-required': (s) => chalk.yellow.bold(s),
  'not-ready': (s) => chalk.red.bold(s),
  'insufficient-evidence': (s) => chalk.red.bold(s),
};

function icon(sev: Severity): string {
  return sev === 'critical' ? '🔴' : sev === 'warning' ? '🟡' : '🔵';
}

function scoreColor(score: number): string {
  const s = String(score);
  if (score >= 80) return chalk.green.bold(s);
  if (score >= 50) return chalk.yellow.bold(s);
  return chalk.red.bold(s);
}
