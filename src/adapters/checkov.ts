/**
 * Checkov adapter (Apache-2.0), infrastructure-as-code scanning. Opt-in (`--engines checkov`). DeployReady never
 * downloads or installs Checkov. `--skip-download` stops Checkov from fetching external check data; `--quiet`
 * `--compact` keep the output to failed checks without code blocks.
 */
import * as path from 'path';
import type { Finding } from '../types';
import type { EngineAdapter, EngineResult, EngineRunOptions } from './types';
import { execFailure, isObj, parseJson, runBinary, str } from './exec';
import { detectBinary, emptyCoverage, engineFinding, result } from './common';

const ID = 'checkov';

export const CHECKOV_ARGS = ['-d', '.', '-o', 'json', '--quiet', '--compact', '--skip-download'];
export const CHECKOV_INSTALL_HINT = 'checkov is not installed (pipx install checkov). DeployReady never downloads it.';

/** Normalize Checkov JSON (one object, or an array with one object per framework). `undefined` when unrecognized. */
export function parseCheckov(stdout: string, root: string, coverage: { checked: string[]; skipped: string[]; errors: string[] }): Finding[] | undefined {
  const j = parseJson(stdout);
  const reports = Array.isArray(j) ? j : [j];
  if (!reports.every((r) => isObj(r) && (isObj(r.results) || isObj(r.summary)))) return undefined;
  const findings: Finding[] = [];
  const seen = new Set<string>();
  const files = new Set<string>();
  for (const rep of reports as Array<Record<string, unknown>>) {
    const failed = isObj(rep.results) ? rep.results.failed_checks : undefined;
    for (const c of Array.isArray(failed) ? failed : []) {
      if (!isObj(c)) continue;
      const fp = str(c.file_path) ?? str(c.repo_file_path);
      const rel = fp ? path.relative(root, path.resolve(root, fp.replace(/^[/\\]+/, ''))) : '';
      if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) continue;
      const file = rel.split(path.sep).join('/');
      files.add(file);
      const id = str(c.check_id) ?? 'CKV';
      const range = Array.isArray(c.file_line_range) ? c.file_line_range : [];
      const line = typeof range[0] === 'number' && range[0] > 0 ? range[0] : undefined;
      const key = `${id}:${file}:${line ?? ''}:${str(c.resource) ?? ''}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const guideline = str(c.guideline);
      const sev = (str(c.severity) ?? '').toUpperCase();
      findings.push(engineFinding(ID, {
        key,
        rule: 'iac-misconfiguration',
        title: `${id}: ${str(c.check_name) ?? 'check failed'}`.slice(0, 200),
        // Checkov only reports severity with a platform key; without one every failed check is a warning.
        severity: sev === 'LOW' || sev === 'INFO' ? 'info' : 'warning',
        description: `Checkov check ${id} failed for ${str(c.resource) ?? 'a resource'} in ${file}.${guideline ? ` ${guideline}` : ''}`,
        recommendation: guideline ? `See ${guideline}` : 'Follow the Checkov check guidance for this misconfiguration.',
        file,
        line,
      }));
    }
    const summary = isObj(rep.summary) ? rep.summary : {};
    const passed = typeof summary.passed === 'number' ? summary.passed : 0;
    const failedN = typeof summary.failed === 'number' ? summary.failed : 0;
    if (passed + failedN > 0) files.add(`${str(rep.check_type) ?? 'iac'} (${passed + failedN} checks)`);
  }
  coverage.checked.push(...files);
  return findings;
}

export const checkovAdapter: EngineAdapter = {
  id: ID,
  label: 'Checkov (infrastructure-as-code misconfiguration)',
  capabilities: ['sast'],
  installHint: CHECKOV_INSTALL_HINT,
  networked: false,
  optIn: true,
  detect: () => detectBinary('checkov'),
  applicable: () => true,
  async run(root: string, opts: EngineRunOptions): Promise<EngineResult> {
    const started = Date.now();
    const coverage = emptyCoverage();
    const bin = (await detectBinary('checkov')).path;
    if (!bin) { coverage.errors.push(CHECKOV_INSTALL_HINT); return result([], coverage, started); }
    const r = await runBinary(bin, CHECKOV_ARGS, { cwd: root, timeoutMs: opts.timeoutMs });
    const fail = execFailure(r, 'checkov');
    if (fail) { coverage.errors.push(fail); return result([], coverage, started); }
    // Checkov exits 1 when checks fail; that is a normal run. Anything else must still parse as a report.
    const findings = parseCheckov(r.stdout, root, coverage);
    if (!findings) {
      coverage.errors.push(`checkov exited with code ${r.code}: ${r.stderr.trim().slice(0, 200) || 'output was not the expected JSON'}`);
      return result([], coverage, started);
    }
    if (!coverage.checked.length) coverage.skipped.push('checkov: no infrastructure-as-code files were recognized');
    return { ...result(findings, coverage, started), summary: `${findings.length} failed check(s)` };
  },
};
