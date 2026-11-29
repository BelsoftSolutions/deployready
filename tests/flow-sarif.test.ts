import { toSarif } from '../src/ui/Sarif';
import type { Finding, ScanReport } from '../src/types';

const base: Finding = { id: 'x', rule: 'ssrf', title: 'SSRF', severity: 'critical', category: 'security', source: 'static', description: 'd', recommendation: 'r' };
const report = (findings: Finding[]) => ({ findings } as unknown as ScanReport);

describe('SARIF relatedLocations (cross-file flow)', () => {
  it('emits relatedLocations for findings with `related`', () => {
    const log = toSarif(report([{ ...base, file: 'app/routes/a.js', line: 5, crossFile: true, related: [{ file: 'app\\lib\\h.js', line: 12, note: 'url-fetch sink in fetchIt' }] }]), '1.0.0');
    const r = (log.runs[0] as any).results[0];
    expect(r.relatedLocations).toEqual([
      { id: 1, physicalLocation: { artifactLocation: { uri: 'app/lib/h.js', uriBaseId: '%SRCROOT%' }, region: { startLine: 12 } }, message: { text: 'url-fetch sink in fetchIt' } },
    ]);
    expect(r.locations[0].physicalLocation.region.startLine).toBe(5);
  });

  it('omits relatedLocations when there is nothing related', () => {
    const log = toSarif(report([{ ...base, file: 'a.js', line: 1 }, { ...base, rule: 'x2', file: 'b.js', related: [] }]), '1.0.0');
    for (const r of (log.runs[0] as any).results) expect(r.relatedLocations).toBeUndefined();
  });

  it('defaults a missing related line to 1 and omits an empty note message', () => {
    const log = toSarif(report([{ ...base, file: 'a.js', line: 1, related: [{ file: 'lib/h.js' }] }]), '1.0.0');
    const rl = (log.runs[0] as any).results[0].relatedLocations[0];
    expect(rl.physicalLocation.region.startLine).toBe(1);
    expect(rl.message).toBeUndefined();
  });
});
