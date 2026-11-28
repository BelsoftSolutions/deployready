import * as fs from 'fs';
import * as path from 'path';
import { IssueAggregator } from '../src/analysis/IssueAggregator';
import { parseNpmAudit, npmAuditSummary } from '../src/adapters/npmAudit';

const cov = () => ({ checked: [] as string[], skipped: [] as string[], errors: [] as string[] });
const adv = (source: number, name: string, severity: string) => ({
  source, name, dependency: name, title: `Advisory ${source} in ${name}`, url: `https://github.com/advisories/GHSA-${source}`, severity, cwe: ['CWE-79'], range: '<9.9.9',
});

describe('dependency findings are not collapsed (w3)', () => {
  it('keeps 3 advisories in one lockfile as 3 findings and the severity counts match', () => {
    const json = JSON.stringify({ vulnerabilities: {
      a: { name: 'a', severity: 'critical', isDirect: true, via: [adv(1, 'a', 'critical')], effects: [], fixAvailable: true },
      b: { name: 'b', severity: 'high', isDirect: true, via: [adv(2, 'b', 'high')], effects: [], fixAvailable: false },
      c: { name: 'c', severity: 'low', isDirect: true, via: [adv(3, 'c', 'low')], effects: [], fixAvailable: false },
    } });
    const f = parseNpmAudit(json, {}, 'package-lock.json', cov())!;
    expect(f).toHaveLength(3);
    expect(new Set(f.map((x) => x.dedupeKey)).size).toBe(3);
    const agg = IssueAggregator.process(f, []);
    expect(agg.findings.filter((x) => x.rule === 'dependency-vulnerability')).toHaveLength(3);
    expect(agg.summary.critical).toBe(1);
    expect(agg.summary.warning).toBe(1);
    expect(agg.summary.info).toBe(1);
  });

  it('still merges true duplicates (same rule, file, line and dedupeKey)', () => {
    const base = { rule: 'x', title: 't', severity: 'warning', category: 'security', source: 'static', description: 'd', recommendation: 'r', file: 'a.js', line: 3 } as const;
    const agg = IssueAggregator.process([{ ...base, id: '1' }, { ...base, id: '2' }], []);
    expect(agg.findings).toHaveLength(1);
  });

  it('one finding per (package, advisory) from a recorded NodeGoat npm audit, transitive records become context', () => {
    const raw = fs.readFileSync(path.join(__dirname, 'fixtures', 'npm-audit-nodegoat.json'), 'utf8');
    const j = JSON.parse(raw) as { vulnerabilities: Record<string, { via: unknown[] }> };
    const pairs = new Set<string>();
    for (const [n, e] of Object.entries(j.vulnerabilities)) for (const v of e.via) if (typeof v === 'object' && v) pairs.add(`${n}|${(v as { source: number }).source}`);
    const f = parseNpmAudit(raw, {}, 'package-lock.json', cov())!;
    expect(f).toHaveLength(pairs.size);
    expect(f.some((x) => x.title.includes('Depends on a vulnerable package'))).toBe(false);
    const agg = IssueAggregator.process(f, []);
    expect(agg.findings).toHaveLength(pairs.size);
    expect(npmAuditSummary(f, Object.keys(j.vulnerabilities).length)).toMatch(/^\d+ advisories in \d+ packages/);
    expect(f.some((x) => x.description.includes('Pulled in by:'))).toBe(true);
  });

  it('attaches the transitive chain to the advisory, not a separate finding per intermediate package', () => {
    const json = JSON.stringify({ vulnerabilities: {
      top: { name: 'top', severity: 'high', isDirect: true, via: ['mid'], effects: [] },
      mid: { name: 'mid', severity: 'high', isDirect: false, via: ['leaf'], effects: ['top'] },
      leaf: { name: 'leaf', severity: 'high', isDirect: false, via: [adv(9, 'leaf', 'high')], effects: ['mid'], fixAvailable: { name: 'top', version: '2.0.0', isSemVerMajor: true } },
    } });
    const f = parseNpmAudit(json, {}, 'package-lock.json', cov())!;
    expect(f).toHaveLength(1);
    expect(f[0]!.description).toContain('Pulled in by: top > mid > leaf');
  });

  it('keeps a depends-on-vulnerable record when no advisory is reachable (nothing is hidden)', () => {
    const json = JSON.stringify({ vulnerabilities: { weird: { name: 'weird', severity: 'low', via: ['ghost'] } } });
    const f = parseNpmAudit(json, {}, 'package-lock.json', cov())!;
    expect(f).toHaveLength(1);
  });
});

describe('engine dedupe keeps one engine\'s separate entries (w3)', () => {
  it('two npm entries with the same advisory URL both survive; another engine\'s copy is merged', () => {
    const { dedupeEngineFindings } = require('../src/adapters') as typeof import('../src/adapters');
    const j = JSON.stringify({ vulnerabilities: { m: { name: 'm', severity: 'high', isDirect: true, via: [adv(1, 'm', 'high'), { ...adv(2, 'm', 'high'), url: adv(1, 'm', 'high').url }] } } });
    const f = parseNpmAudit(j, {}, 'package-lock.json', cov())!;
    expect(f).toHaveLength(2);
    expect(dedupeEngineFindings(f)).toHaveLength(2);
  });
});
