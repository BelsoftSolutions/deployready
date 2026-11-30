import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { MAX_BODY, buildFeedback, excerptFor, scrubPaths } from '../src/cli/feedbackCmd';
import type { Finding } from '../src/types';

let root: string;
beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'w7-fb-'));
});

const fakeKey = 'sk_' + 'live_' + 'aB3dE5gH7jK9mN1pQ3sT5vW7';
const finding = (file: string, line: number): Finding =>
  ({ id: 'abc123', rule: 'hardcoded-secret', title: 't', severity: 'critical', category: 'security', source: 'static', description: 'd', recommendation: 'r', file, line }) as Finding;
const stack = { stack: 'nextjs', language: 'typescript', evidence: [] } as never;

describe('feedback', () => {
  it('redacts secrets and limits the excerpt to 5 lines', () => {
    const lines = Array.from({ length: 30 }, (_, i) => `const line${i} = ${i};`);
    lines[14] = `const stripeKey = "${fakeKey}";`;
    fs.writeFileSync(path.join(root, 'a.ts'), lines.join('\n'));
    const ex = excerptFor(root, 'a.ts', 15);
    expect(ex.split('\n').length).toBeLessThanOrEqual(5);
    expect(ex).toContain('stripeKey');
    expect(ex).not.toContain(fakeKey);
    const fb = buildFeedback({ type: 'fp', finding: finding('a.ts', 15), report: { stack, target: root }, root });
    expect(fb.body).not.toContain(fakeKey);
    expect(fb.url).not.toContain(fakeKey);
    expect(fb.body).toContain('hardcoded-secret');
    expect(fb.body).toContain('.ts');
  });

  it('leaks no absolute path', () => {
    fs.mkdirSync(path.join(root, 'src'));
    fs.writeFileSync(path.join(root, 'src', 'b.py'), `open("${root.replace(/\\/g, '/')}/data.txt")\nopen("${os.homedir()}/x")\n`);
    const fb = buildFeedback({ type: 'fp', finding: finding('src/b.py', 1), report: { stack, target: root }, root });
    expect(fb.body).not.toContain(root);
    expect(fb.body).not.toContain(root.replace(/\\/g, '/'));
    expect(decodeURIComponent(fb.url)).not.toContain(root);
    expect(fb.body).not.toContain('b.py');
    expect(fb.body).toContain('.py');
  });

  it('refuses files outside the project', () => {
    expect(excerptFor(root, '../../etc/passwd', 1)).toBe('');
    expect(excerptFor(root, path.join(os.tmpdir(), 'x'), 1)).toBe('');
  });

  it('truncates the body and builds a template URL', () => {
    const huge = 'x'.repeat(100000);
    fs.writeFileSync(path.join(root, 'c.js'), `${huge}\n${huge}\n`);
    const fb = buildFeedback({ type: 'missed', root });
    expect(fb.body.length).toBeLessThanOrEqual(MAX_BODY);
    expect(fb.url).toMatch(/^https:\/\/github\.com\/BelsoftSolutions\/deployready\/issues\/new\?template=missed-issue\.yml&title=/);
    const big = buildFeedback({ type: 'fp', finding: finding('c.js', 1), report: { stack, target: root }, root });
    expect(big.body.length).toBeLessThanOrEqual(MAX_BODY);
    expect(big.url.length).toBeLessThan(5000);
  });

  it('scrubPaths handles both slash styles', () => {
    expect(scrubPaths(`${root}/x and ${root.replace(/\//g, '\\')}\\y`, root)).not.toContain(path.basename(root));
  });
});
