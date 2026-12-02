import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { parseNpmAudit, findNpmLockDirs, npmAuditAdapter } from '../src/adapters/npmAudit';

const cov = () => ({ checked: [] as string[], skipped: [] as string[], errors: [] as string[] });
const AUDIT = JSON.stringify({
  vulnerabilities: {
    esbuild: { name: 'esbuild', severity: 'critical', isDirect: true, via: [{ source: 1, title: 'Dev server request', severity: 'critical', url: 'https://github.com/advisories/GHSA-1', range: '<0.2' }], effects: [], fixAvailable: false },
    fsevents: { name: 'fsevents', severity: 'high', isDirect: false, via: [{ source: 2, title: 'Code exec', severity: 'high', url: 'https://github.com/advisories/GHSA-2', range: '<2' }], effects: [] },
    lodash: { name: 'lodash', severity: 'critical', isDirect: true, via: [{ source: 3, title: 'Prototype pollution', severity: 'critical', url: 'https://github.com/advisories/GHSA-3', range: '<4.17.21' }], effects: [] },
  },
});
const LOCK = { lockfileVersion: 3, packages: { '': {}, 'node_modules/esbuild': { version: '0.1.0', dev: true }, 'node_modules/fsevents': { version: '1.0.0', os: ['nonexistent-os'] }, 'node_modules/lodash': { version: '4.17.0' } } };

describe('dependency signal', () => {
  it('marks dev-only and other-OS advisories as info, keeps production ones', () => {
    const f = parseNpmAudit(AUDIT, LOCK, 'package-lock.json', cov())!;
    const by = (n: string) => f.find((x) => x.title.startsWith(n))!;
    expect(by('esbuild').severity).toBe('info');
    expect(by('esbuild').title).toContain('dev dependency');
    expect(by('fsevents').severity).toBe('info');
    expect(by('fsevents').title).toContain('nonexistent-os-only');
    expect(by('lodash').severity).toBe('critical');
  });
  it('finds nested lockfiles (frontend/ and backend/)', () => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-lock-'));
    for (const p of ['package-lock.json', 'frontend/package-lock.json', 'backend/package-lock.json', 'node_modules/x/package-lock.json']) {
      fs.mkdirSync(path.dirname(path.join(d, p)), { recursive: true });
      fs.writeFileSync(path.join(d, p), '{}');
    }
    expect(findNpmLockDirs(d).sort()).toEqual(['', 'backend', 'frontend']);
    fs.rmSync(d, { recursive: true, force: true });
  });
  it('an empty lockfile with declared dependencies is an error, never a pass', async () => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-lock-'));
    fs.writeFileSync(path.join(d, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': {} } }));
    fs.writeFileSync(path.join(d, 'package.json'), JSON.stringify({ dependencies: { express: '^4.0.0' } }));
    const r = await npmAuditAdapter.run(d, { timeoutMs: 20000 } as never);
    expect(r.coverage.errors.join(' ')).toMatch(/0 packages/);
    expect(r.coverage.checked).toEqual([]);
    fs.rmSync(d, { recursive: true, force: true });
  });
});

import { IssuePresenter } from '../src/ui/IssuePresenter';
import { IssueAggregator } from '../src/analysis/IssueAggregator';
import { makeFinding } from '../src/utils/finding';
import type { ScanReport } from '../src/types';

describe('default output collapses dependency advisories', () => {
  it('prints a per-package summary instead of one block per advisory, JSON keeps every row', () => {
    const findings = Array.from({ length: 30 }, (_, i) =>
      makeFinding({ rule: 'dependency-vulnerability', title: `pkg${i % 10}@1.0.0: advisory ${i}`, severity: 'warning', category: 'security', source: 'engine:npm-audit', description: 'd', recommendation: 'r', file: 'package-lock.json', dedupeKey: `k${i}` }),
    );
    const agg = IssueAggregator.process(findings);
    const report = {
      target: '/app', startedAt: '', finishedAt: '', version: '0', stack: { stack: 'express', language: 'javascript', evidence: [] },
      graph: { root: '/app', stack: { stack: 'express', language: 'javascript', evidence: [] }, entryPoints: [], modules: [], routes: [], fileCount: 1 },
      findings: agg.findings, score: agg.score, summary: agg.summary,
    } as unknown as ScanReport;
    const lines: string[] = [];
    const spy = jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => void lines.push(a.join(' ')));
    IssuePresenter.display(report);
    spy.mockRestore();
    const out = lines.join('\n');
    expect(out).toMatch(/30 dependency advisories in 10 packages/);
    expect(out).not.toMatch(/advisory 29/);
    expect(report.findings).toHaveLength(30);
  });
});
