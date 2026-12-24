import { IssueAggregator } from '../src/analysis/IssueAggregator';
import { makeFinding } from '../src/utils/finding';
import type { Finding } from '../src/types';

const base = { title: 't', severity: 'info' as const, category: 'security' as const, description: 'd', recommendation: 'r' };
const known: Finding = makeFinding({ ...base, rule: 'hardcoded-secret', source: 'static', severity: 'critical', file: 'src/a.js', line: 4 });
const ai = (extra: Partial<Finding>): Finding => makeFinding({ ...base, rule: 'hardcoded-secret', source: 'ai', unverified: true, ...extra });
const merged = (f: Finding): Finding[] => IssueAggregator.process([known], [f]).findings;

describe('AI findings that only repeat a scanner finding', () => {
  it('are dropped, with or without the file and line', () => {
    expect(merged(ai({ file: 'src/a.js' }))).toHaveLength(1);
    expect(merged(ai({ file: 'src/a.js', line: 4 }))).toHaveLength(1);
    expect(merged(ai({}))).toHaveLength(1);
  });
  it('keeps what the scanner does not have: another file, line or rule', () => {
    expect(merged(ai({ file: 'src/b.js' }))).toHaveLength(2);
    expect(merged(ai({ file: 'src/a.js', line: 9 }))).toHaveLength(2);
    expect(merged(ai({ rule: 'ai-finding', file: 'src/a.js' }))).toHaveLength(2);
  });
});
