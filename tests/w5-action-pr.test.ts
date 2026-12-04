import * as fs from 'fs';
import * as path from 'path';
// eslint-disable-next-line @typescript-eslint/no-var-requires
const { buildSummary } = require('../action/summary.js');

const base = { score: 80, summary: { critical: 1, warning: 0, info: 0 }, findings: [{ rule: 'eval-usage', title: 'eval', severity: 'critical', file: 'src/a.js', line: 3 }] };

describe('w5 action PR mode', () => {
  it('summary says new-findings-only and drops the whole-project score', () => {
    const md = buildSummary({ ...base, diff: { base: 'origin/main', changed: ['src/a.js'], notes: [] } }, { exitCode: 2, failOn: 'critical' });
    expect(md).toContain('PR mode: new findings only');
    expect(md).toContain('origin/main');
    expect(md).not.toContain('Score:');
    expect(md).toContain('src/a.js:3');
  });
  it('says so when the pull request adds nothing', () => {
    const md = buildSummary({ score: 100, summary: { critical: 0, warning: 0, info: 0 }, findings: [], diff: { base: 'origin/main', changed: ['x.js'] } }, { exitCode: 0 });
    expect(md).toContain('No new findings in this pull request.');
  });
  it('a normal report is unchanged', () => {
    const md = buildSummary(base, { exitCode: 2 });
    expect(md).toContain('**Score: 80/100**');
    expect(md).not.toContain('PR mode');
  });
  it('action.yml wires pr-mode to --diff origin/<base> and keeps existing inputs', () => {
    const y = fs.readFileSync(path.join(__dirname, '..', 'action.yml'), 'utf8');
    for (const k of ['path:', 'fail-on:', 'version:', 'comment:', 'sarif:', 'args:', 'pr-mode:']) expect(y).toContain(`  ${k}`);
    expect(y).toContain('--diff "origin/${DR_BASE_REF}"');
    expect(y).toContain('"${diff_args[@]}"');
  });
});
