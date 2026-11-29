import { toCiJson } from '../src/core/CiGate';
import { IssueAggregator } from '../src/analysis/IssueAggregator';
import { makeFinding } from '../src/utils/finding';
import type { Finding, ScanReport } from '../src/types';

function reportOf(findings: Finding[]): ScanReport {
  const agg = IssueAggregator.process(findings);
  return {
    target: '/app', startedAt: '2026-11-29T00:00:00Z', finishedAt: '', version: '0.7.1',
    stack: { stack: 'express', language: 'javascript', evidence: [] },
    graph: { root: '/app', stack: { stack: 'express', language: 'javascript', evidence: [] }, entryPoints: [], modules: [], routes: [], fileCount: 2 },
    findings: agg.findings, score: agg.score, summary: agg.summary,
  } as ScanReport;
}

describe('JSON output keeps the cross-file link', () => {
  it('emits crossFile and related for a cross-file finding, and nothing extra for a same-file one', () => {
    const base = { title: 't', severity: 'warning' as const, category: 'security' as const, source: 'static' as const, description: 'd', recommendation: 'r' };
    const cross = { ...makeFinding({ ...base, rule: 'nosql-injection', file: 'routes/a.js', line: 3 }), crossFile: true, related: [{ file: 'data/dao.js', line: 9, note: 'nosql-filter sink in Dao.find' }] };
    const same = makeFinding({ ...base, rule: 'ssrf', file: 'routes/b.js', line: 4 });
    const json = toCiJson(reportOf([cross, same]), 'none') as { findings: Array<Record<string, unknown>> };
    const c = json.findings.find((f) => f.rule === 'nosql-injection')!;
    const s = json.findings.find((f) => f.rule === 'ssrf')!;
    expect(c.crossFile).toBe(true);
    expect(c.related).toEqual([{ file: 'data/dao.js', line: 9, note: 'nosql-filter sink in Dao.find' }]);
    expect(s).not.toHaveProperty('crossFile');
    expect(s).not.toHaveProperty('related');
  });
});
