import * as fs from 'fs';
import * as path from 'path';

const root = path.join(__dirname, '..');
const read = (rel: string) => fs.readFileSync(path.join(root, rel), 'utf8');
const uses = (text: string) => [...text.matchAll(/^\s*(?:-\s*)?uses:\s*(\S+)/gm)].map((m) => m[1]);

describe('GitHub Action supply chain', () => {
  const workflows = fs
    .readdirSync(path.join(root, '.github', 'workflows'))
    .filter((f) => /\.ya?ml$/.test(f))
    .map((f) => path.join('.github', 'workflows', f));

  it.each(['action.yml', ...workflows])('%s pins every third-party action to a full commit SHA', (file) => {
    const external = uses(read(file)).filter((u) => !u.startsWith('./'));
    expect(external.length).toBeGreaterThan(0);
    for (const u of external) expect(u).toMatch(/@[0-9a-f]{40}$/);
  });

  it.each(['docs/GITHUB-ACTION.md', 'docs/github-action-example.yml'])('%s shows the current release', (file) => {
    const { version } = JSON.parse(read('package.json'));
    const own = uses(read(file)).filter((u) => u.startsWith('BelsoftSolutions/deployready@'));
    expect(own.length).toBeGreaterThan(0);
    for (const u of own) expect(u).toBe(`BelsoftSolutions/deployready@v${version}`);
  });
});
