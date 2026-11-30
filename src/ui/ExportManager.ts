/**
 * Export a scan report to markdown. Findings already carry only redacted
 * evidence, so the exported file is safe to share with a team.
 */
import * as fs from 'fs/promises';
import * as path from 'path';
import { HtmlReporter } from './HtmlReporter';
import { isNote, isNonScored, isUnverified } from '../analysis/ScoreCalculator';
import { SCORE_DISCLAIMER } from '../core/releaseState';
import type { Finding, ScanReport, Severity } from '../types';
import { sanitizeReport } from './sanitize';
import { contextFromReport, explainFinding } from '../analysis/explain';
import type { ExplainContext } from '../analysis/explain';
import { authzMarkdown } from '../active/authzReport';
import { COMMON_PATH_TITLE, OUTCOME_LABEL, capLine, commonPathReport, controlLine, guessedFindings, isGuessed } from './commonPathSection';

export class ExportManager {
  private static ctx: ExplainContext = {};

  /** Write `deployready-report.md` to `outDir`; returns the path written. */
  static async saveMarkdown(report: ScanReport, outDir: string): Promise<string> {
    const file = path.join(outDir, 'deployready-report.md');
    await fs.writeFile(file, ExportManager.toMarkdown(report), 'utf8');
    return file;
  }

  /** Write a self-contained HTML dashboard to `outDir`; returns the path. */
  static async saveHtml(report: ScanReport, outDir: string): Promise<string> {
    const file = path.join(outDir, 'deployready-report.html');
    await fs.writeFile(file, HtmlReporter.render(report), 'utf8');
    return file;
  }

  static toMarkdown(raw: ScanReport): string {
    const report = sanitizeReport(raw);
    ExportManager.ctx = contextFromReport(report);
    const lines: string[] = [];
    lines.push(`# DeployReady Report`);
    lines.push('');
    lines.push(`- **Target:** \`${report.target}\``);
    lines.push(`- **Score:** ${report.score}/100`);
    if (report.release) lines.push(`- **${report.release.line.replace(/^Release: /, 'Release:** ')}`);
    lines.push(`- _${SCORE_DISCLAIMER}_`);
    lines.push(`- **Stack:** ${report.stack.stack} (${report.stack.language})`);
    lines.push(`- **Scanned:** ${report.startedAt}`);
    lines.push(
      `- **Findings:** ${report.summary.critical} critical · ${report.summary.warning} warning · ${report.summary.info} info`,
    );
    const unverified = report.findings.filter(isUnverified).length;
    if (unverified) lines.push(`- **AI suggestions:** ${unverified} (unverified, not scored)`);
    const notes = report.findings.filter(isNote);
    if (notes.length) lines.push(`- **Notes:** ${notes.length} (not scored)`);
    lines.push('');
    if (report.coverage?.length) {
      lines.push('## Coverage', '', '| Area | State | Why |', '| --- | --- | --- |');
      for (const a of report.coverage) {
        const cell = (x: string): string => x.replace(/[\r\n]+/g, ' ').replace(/\|/g, '\\|');
        lines.push(`| ${cell(a.label)}${a.mandatory ? ' (required)' : ''} | ${a.state} | ${cell(a.reason)} |`);
      }
      lines.push('');
    }
    lines.push(...authzMarkdown(report.authz));

    if (report.aiSummary) {
      lines.push(`## AI Summary (unverified)`);
      lines.push('');
      lines.push(report.aiSummary);
      lines.push('');
    }

    for (const sev of ['critical', 'warning', 'info'] as Severity[]) {
      const group = report.findings.filter((f) => f.severity === sev && !isNonScored(f) && !isGuessed(f));
      if (!group.length) continue;
      lines.push(`## ${sev.toUpperCase()} (${group.length})`);
      lines.push('');
      for (const f of group) lines.push(...ExportManager.findingMd(f));
      lines.push('');
    }

    const suggestions = report.findings.filter(isUnverified);
    if (suggestions.length) {
      lines.push(`## AI SUGGESTIONS — unverified, not scored (${suggestions.length})`);
      lines.push('');
      for (const f of suggestions) lines.push(...ExportManager.findingMd(f));
      lines.push('');
    }

    if (notes.length) {
      lines.push(`## NOTES (not scored) (${notes.length})`);
      lines.push('');
      for (const f of notes) lines.push(...ExportManager.findingMd(f));
      lines.push('');
    }

    const cp = commonPathReport(report);
    if (cp) {
      const guessed = guessedFindings(report.findings);
      lines.push(`## ${COMMON_PATH_TITLE}`);
      lines.push('');
      lines.push(`- **Target:** \`${cp.target}\``);
      lines.push(`- **Control:** ${controlLine(cp)}`);
      lines.push(`- **Cap:** ${capLine(cp)}`);
      lines.push('- Guessed findings count in the summary and score at their capped severity.');
      if (cp.aborted) lines.push(`- **Aborted:** ${cp.aborted}`);
      lines.push('');
      if (guessed.length) {
        lines.push(`### Guessed findings (${guessed.length})`);
        lines.push('');
        for (const f of guessed) lines.push(...ExportManager.findingMd(f));
      } else {
        lines.push('No guessed path was proven exposed.');
        lines.push('');
      }
      lines.push(`### Requested paths (${cp.probed.length})`);
      lines.push('');
      lines.push('| Path | Status | Outcome | Reason |');
      lines.push('| --- | --- | --- | --- |');
      for (const p of cp.probed) {
        lines.push(`| \`${p.path}\` | ${p.status ?? '-'} | ${OUTCOME_LABEL[p.outcome]} | ${p.reason.replace(/\|/g, '\\|')} |`);
      }
      lines.push('');
      if (cp.covered?.length) {
        lines.push(`Covered by the normal scan, not requested again: ${cp.covered.map((c) => `\`${c}\``).join(', ')}`);
        lines.push('');
      }
    }

    lines.push('---');
    lines.push(`_Generated by DeployReady v${report.version}_`);
    return lines.join('\n');
  }

  private static findingMd(f: Finding): string[] {
    const loc = f.endpoint ?? (f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : '—');
    const out = [`### ${f.title}`, '', `- **Where:** \`${loc}\``, `- **Source:** ${f.source}${isUnverified(f) ? ' (unverified)' : isNote(f) ? ' (note, not scored)' : ''}`];
    if (f.owasp) out.push(`- **OWASP:** ${f.owasp}`);
    if (f.cwe) out.push(`- **CWE:** ${f.cwe}`);
    if (f.evidence) out.push(`- **Evidence:** \`${f.evidence}\``);
    if (f.proof) {
      out.push('- **Proof** (reproduce it; secrets redacted, $TOKEN / $TOKEN_B are your --token / --token-b):');
      out.push('', '  ```sh', `  ${f.proof.request}`, '  ```', '');
      if (f.proof.status !== undefined) out.push(`  - **Status:** ${f.proof.status}`);
      if (f.proof.response) out.push(`  - **Response:** \`${f.proof.response.replace(/`/g, "'").replace(/\s*\n\s*/g, ' ')}\``);
      if (f.proof.control) out.push(`  - **Control:** ${f.proof.control}`);
    }
    out.push(`- **Description:** ${f.description}`);
    out.push(`- **Fix:** ${f.recommendation}`);
    if (!isNonScored(f)) {
      const x = explainFinding(f, ExportManager.ctx);
      out.push(`- **What can happen:** ${x.whatCanHappen}`);
      out.push('- **How to fix:**', '', ...x.fix.split('\n').map((l) => (l ? `  ${l}` : l)), '');
      out.push(`- **How DeployReady verifies it:** ${x.verify}`);
    }
    out.push('');
    return out;
  }
}
