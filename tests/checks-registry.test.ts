import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { CHECK_MODULES, type CheckModule } from '../src/analysis/checks';
import { VulnerabilityDetector, type StaticScanIssues } from '../src/analysis/VulnerabilityDetector';
import { makeFinding } from '../src/utils/finding';

describe('pluggable checks registry', () => {
  const seen: string[] = [];
  const mod: CheckModule = {
    fileChecks: [
      {
        id: 'test/echo',
        appliesTo: (p) => /\.(js|ya?ml)$/.test(p),
        run: ({ relPath, lines }) => {
          seen.push(relPath);
          return lines.some((l) => l.includes('MARK'))
            ? [makeFinding({ rule: 'test-mark', title: 'mark', severity: 'warning', category: 'security', source: 'static', file: relPath, line: 1, description: 'd', recommendation: 'r' })]
            : [];
        },
      },
      { id: 'test/boom', appliesTo: () => true, run: () => { throw new Error('bug'); } },
    ],
    projectChecks: [
      { id: 'test/project', run: ({ sources }) => (sources.has('app.js') ? [makeFinding({ rule: 'test-project', title: 'p', severity: 'info', category: 'security', source: 'static', description: 'd', recommendation: 'r' })] : []) },
    ],
  };

  beforeAll(() => CHECK_MODULES.push(mod));
  afterAll(() => CHECK_MODULES.splice(CHECK_MODULES.indexOf(mod), 1));

  it('runs file checks on source and config files, project checks once, and records crashing checks', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-checks-'));
    fs.writeFileSync(path.join(dir, 'app.js'), '// MARK\nconst a = 1;\n');
    fs.writeFileSync(path.join(dir, 'docker-compose.yml'), 'services: {}\n');
    const issues: StaticScanIssues = { unreadable: [] };
    const findings = await VulnerabilityDetector.scan(dir, issues);
    expect(seen).toEqual(expect.arrayContaining(['app.js', 'docker-compose.yml']));
    expect(findings.map((f) => f.rule)).toEqual(expect.arrayContaining(['test-mark', 'test-project']));
    expect(issues.checkErrors).toEqual(expect.arrayContaining(['test/boom:app.js']));
  });
});
