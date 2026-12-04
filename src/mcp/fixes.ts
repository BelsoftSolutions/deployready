/**
 * Non-interactive application of DeployReady's deterministic fixes. Shared by the MCP
 * `apply_safe_fixes` tool and `deployready analyze --fix`. Never asks anything, never uses AI.
 */
import * as path from 'path';
import { FileEditor } from '../agent/FileEditor';
import { FixManager } from '../agent/FixManager';
import { isNonScored } from '../analysis/ScoreCalculator';
import { writeRegressionTests } from '../agent/regressionTests';
import type { Finding } from '../types';

export interface FixOutcome {
  id: string;
  rule: string;
  title: string;
  file?: string;
  line?: number;
  message: string;
  backup: string | null;
}

export interface SafeFixResult {
  applied: FixOutcome[];
  skipped: FixOutcome[];
  /** Regression test files written next to the project's tests (project-relative). */
  tests?: string[];
  /** One-line notes about the regression tests (no runner, skipped fixes). */
  testNotes?: string[];
}

/** Findings a deterministic fix may be attempted for (scored, with a concrete safe fixer). */
export function fixableFindings(findings: Finding[], opts: { source?: boolean } = {}): Finding[] {
  const source = opts.source ?? true;
  return findings.filter((f) => !isNonScored(f) && FixManager.autoFixable(f) && (source || f.rule === 'env-not-ignored'));
}

/** `source: false` limits the fixes to project hygiene (.gitignore, git index); application source is never edited. */
export async function applySafeFixes(target: string, findings: Finding[], opts: { source?: boolean } = {}): Promise<SafeFixResult> {
  const root = path.resolve(target);
  const results = await FixManager.autoFixAll(fixableFindings(findings, opts), new FileEditor(root));
  const out: SafeFixResult = { applied: [], skipped: [] };
  for (const r of results) {
    const f = r.finding;
    const row: FixOutcome = {
      id: f.id,
      rule: f.rule,
      title: f.title,
      file: f.file,
      line: f.line,
      message: r.message,
      backup: r.backup,
    };
    (r.applied ? out.applied : out.skipped).push(row);
  }
  if (out.applied.length) {
    const reg = await writeRegressionTests(root, out.applied);
    if (reg.written.length) out.tests = reg.written.map((w) => w.file);
    if (reg.notes.length) out.testNotes = reg.notes;
  }
  return out;
}
