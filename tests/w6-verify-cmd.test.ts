import { judgeStatic } from '../src/cli/verifyCmd';
import type { Finding } from '../src/types';

const f = (over: Partial<Finding>): Finding =>
  ({ id: 'aaaaaaaaaaaa', rule: 'weak-hash', severity: 'warning', title: 'Weak hash', source: 'static', category: 'security', description: '', recommendation: '', file: 'app.js', line: 2, evidence: "createHash('md5')", ...over }) as Finding;

describe('verify command judgement', () => {
  it('id present: STILL PRESENT, exit 1, with evidence', () => {
    const r = judgeStatic('aaaaaaaaaaaa', [f({})]);
    expect(r.outcome).toBe('STILL PRESENT');
    expect(r.exitCode).toBe(1);
    expect(r.evidence).toContain('md5');
    expect(r.file).toBe('app.js');
  });

  it('rule with no findings: FIXED, exit 0', () => {
    const r = judgeStatic('weak-hash', []);
    expect(r.outcome).toBe('FIXED');
    expect(r.exitCode).toBe(0);
  });

  it('rule still present: STILL PRESENT', () => {
    expect(judgeStatic('weak-hash', [f({})]).exitCode).toBe(1);
  });

  it('id absent and no original report: INCONCLUSIVE, exit 2 (cannot tell fixed from never existed)', () => {
    const r = judgeStatic('aaaaaaaaaaaa', []);
    expect(r.outcome).toBe('INCONCLUSIVE');
    expect(r.exitCode).toBe(2);
  });

  it('with the original: gone is FIXED, moved line is STILL PRESENT, same rule+file new evidence is CHANGED', () => {
    const orig = f({});
    expect(judgeStatic(orig.id, [], orig).outcome).toBe('FIXED');
    const moved = f({ id: 'bbbbbbbbbbbb', line: 9 });
    const st = judgeStatic(orig.id, [moved], orig);
    expect(st.outcome).toBe('STILL PRESENT');
    expect(st.detail).toMatch(/moved/);
    const changed = f({ id: 'cccccccccccc', evidence: "createHash('sha1')" });
    const ch = judgeStatic(orig.id, [changed], orig);
    expect(ch.outcome).toBe('CHANGED');
    expect(ch.exitCode).toBe(1);
  });

  it('a could-not-check note is never proof of anything', () => {
    const note = f({ note: true, severity: 'info' });
    expect(judgeStatic('weak-hash', [note]).outcome).toBe('INCONCLUSIVE');
  });

  it('redacts secrets in the evidence line', () => {
    const secret = 'sk_' + 'live_' + 'aB3dE5gH7jK9mN1pQ3sT5vW7';
    const r = judgeStatic('aaaaaaaaaaaa', [f({ evidence: `const k = "${secret}"` })]);
    expect(r.evidence).not.toContain(secret);
  });
});
