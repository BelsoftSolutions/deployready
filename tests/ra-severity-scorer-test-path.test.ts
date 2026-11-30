import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';
import { SeverityScorer } from '../src/analysis/SeverityScorer';

// Real-app benchmark (0.7.1): SQL built in a .test.ts file was info after the test-path downgrade, then forced back to
// critical by SeverityScorer.
describe('SeverityScorer keeps deliberate downgrades of injection rules', () => {
  it('sql-injection in test code stays info; in app code it is critical', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-sev-'));
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    const sql = 'const t = process.argv[2];\nawait db.exec(`\n  INSERT INTO public.entities VALUES (${t}, 1);\n`);\n';
    fs.writeFileSync(path.join(root, 'src', 'a.test.ts'), sql);
    fs.writeFileSync(path.join(root, 'src', 'a.ts'), sql);
    const f = SeverityScorer.apply(await VulnerabilityDetector.scan(root)).filter((x) => x.rule === 'sql-injection');
    expect(f.map((x) => [x.file, x.severity]).sort()).toEqual([['src/a.test.ts', 'info'], ['src/a.ts', 'critical']]);
    fs.rmSync(root, { recursive: true, force: true });
  });
});

describe('developer scripts', () => {
  it('command-injection in scripts/ with maintainer-only values is info (a request-derived value stays capped at warning); in a route it stays critical', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-scr-'));
    fs.mkdirSync(path.join(root, 'scripts'), { recursive: true });
    fs.mkdirSync(path.join(root, 'server'), { recursive: true });
    fs.writeFileSync(path.join(root, 'scripts', 'release.mjs'), "import { execSync } from 'child_process';\nconst tag = process.argv[2];\nexecSync(`gh release view ${tag}`);\n");
    fs.writeFileSync(path.join(root, 'server', 'app.js'), "const { execSync } = require('child_process');\napp.get('/x', (req, res) => { execSync(`ls ${req.query.dir}`); res.end(); });\n");
    const f = SeverityScorer.apply(await VulnerabilityDetector.scan(root)).filter((x) => x.rule === 'command-injection');
    expect(f.map((x) => [x.file, x.severity]).sort()).toEqual([['scripts/release.mjs', 'info'], ['server/app.js', 'critical']]);
    fs.rmSync(root, { recursive: true, force: true });
  });
});
