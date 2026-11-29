/**
 * Trivy adapter (Apache-2.0), misconfiguration scanning only. Opt-in (`--engines trivy`). DeployReady never
 * downloads Trivy; the user installs it. Only `--scanners misconfig` runs (no vulnerability database), and
 * `--skip-check-update` keeps Trivy from fetching its checks bundle, so the run uses the checks built into
 * the installed binary. No source code or package names leave the machine.
 */
import * as path from 'path';
import type { Finding } from '../types';
import type { EngineAdapter, EngineResult, EngineRunOptions } from './types';
import { execFailure, isObj, parseJson, runBinary, str } from './exec';
import { detectBinary, depSeverity, emptyCoverage, engineFinding, result } from './common';

const ID = 'trivy';

/** Argument vectors (constants; the project root is the process cwd). */
export const TRIVY_FS_ARGS = ['fs', '--scanners', 'misconfig', '--format', 'json', '--quiet', '--skip-check-update', '.'];
export const TRIVY_CONFIG_ARGS = ['config', '--format', 'json', '--quiet', '--skip-check-update', '.'];
export const TRIVY_INSTALL_HINT = 'trivy is not installed (https://trivy.dev/latest/getting-started/installation/). DeployReady never downloads it.';

/** Normalize a Trivy JSON report into findings. `undefined` when it is not a Trivy report. */
export function parseTrivy(stdout: string, root: string, coverage: { checked: string[]; skipped: string[]; errors: string[] }): Finding[] | undefined {
  const j = parseJson(stdout);
  if (!isObj(j) || (j.Results !== undefined && !Array.isArray(j.Results))) return undefined;
  const findings: Finding[] = [];
  const seen = new Set<string>();
  const results = Array.isArray(j.Results) ? j.Results : [];
  for (const r of results) {
    if (!isObj(r)) continue;
    const target = str(r.Target);
    const rel = target ? path.relative(root, path.resolve(root, target)) : '';
    if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) continue; // never report paths outside the project
    const file = rel.split(path.sep).join('/');
    coverage.checked.push(file);
    for (const m of Array.isArray(r.Misconfigurations) ? r.Misconfigurations : []) {
      if (!isObj(m) || (str(m.Status) && str(m.Status) !== 'FAIL')) continue;
      const id = str(m.ID) ?? str(m.AVDID) ?? 'misconfiguration';
      const cause = isObj(m.CauseMetadata) ? m.CauseMetadata : {};
      const line = typeof cause.StartLine === 'number' && cause.StartLine > 0 ? cause.StartLine : undefined;
      const key = `${id}:${file}:${line ?? ''}:${str(cause.Resource) ?? ''}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const title = str(m.Title) ?? str(m.Message) ?? id;
      const url = str(m.PrimaryURL);
      findings.push(engineFinding(ID, {
        key,
        rule: 'iac-misconfiguration',
        title: `${id}: ${title}`.slice(0, 200),
        severity: depSeverity(str(m.Severity)),
        description: `Trivy check ${id} failed in ${file}. ${str(m.Description) ?? str(m.Message) ?? ''}${url ? ` (${url})` : ''}`.trim(),
        recommendation: str(m.Resolution) ?? 'Follow the Trivy check guidance for this misconfiguration.',
        file,
        line,
      }));
    }
  }
  return findings;
}

export const trivyAdapter: EngineAdapter = {
  id: ID,
  label: 'Trivy (infrastructure-as-code misconfiguration)',
  capabilities: ['sast'],
  installHint: TRIVY_INSTALL_HINT,
  networked: false,
  optIn: true,
  detect: () => detectBinary('trivy'),
  applicable: () => true,
  async run(root: string, opts: EngineRunOptions): Promise<EngineResult> {
    const started = Date.now();
    const coverage = emptyCoverage();
    const bin = (await detectBinary('trivy')).path;
    if (!bin) { coverage.errors.push(TRIVY_INSTALL_HINT); return result([], coverage, started); }
    let r = await runBinary(bin, TRIVY_FS_ARGS, { cwd: root, timeoutMs: opts.timeoutMs });
    let findings: Finding[] | undefined;
    let fail = execFailure(r, 'trivy');
    if (!fail) findings = parseTrivy(r.stdout, root, coverage);
    if (!fail && !findings) {
      // Older Trivy builds: fall back to the dedicated `config` subcommand.
      r = await runBinary(bin, TRIVY_CONFIG_ARGS, { cwd: root, timeoutMs: opts.timeoutMs });
      fail = execFailure(r, 'trivy');
      if (!fail) findings = parseTrivy(r.stdout, root, coverage);
    }
    if (fail) { coverage.errors.push(fail); return result([], coverage, started); }
    if (!findings) {
      coverage.errors.push(`trivy exited with code ${r.code}: ${r.stderr.trim().slice(0, 200) || 'output was not the expected JSON'}`);
      return result([], coverage, started);
    }
    if (!coverage.checked.length) coverage.skipped.push('trivy: no infrastructure-as-code files (Dockerfile, Terraform, Kubernetes, compose) were recognized');
    return { ...result(findings, coverage, started), summary: `${findings.length} misconfiguration(s) in ${coverage.checked.length} file(s)` };
  },
};
