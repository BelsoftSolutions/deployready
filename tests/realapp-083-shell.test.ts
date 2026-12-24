import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { PassThrough, Writable } from 'stream';
import { InteractiveShell } from '../src/cli/InteractiveShell';
import { scanGitHistory } from '../src/secrets/history';

async function session(target: string, commands: string[]): Promise<string> {
  const input = new PassThrough();
  const sink = new Writable({ write: (_c, _e, cb) => cb() });
  const logs: string[] = [];
  const spies = (['log', 'warn', 'error', 'info'] as const).map((m) =>
    jest.spyOn(console, m).mockImplementation((...args: unknown[]) => {
      logs.push(args.map(String).join(' '));
    }),
  );
  try {
    const done = new InteractiveShell(target, { input, output: sink }).start();
    for (const cmd of commands) input.write(cmd + '\n');
    input.end();
    await done;
  } finally {
    spies.forEach((s) => s.mockRestore());
  }
  return logs.join('\n').replace(/\x1B\[[0-9;]*[A-Za-z]/g, '');
}

describe('InteractiveShell scans the same static sources as analyze', () => {
  it('lists a key left in git history and an open database rule', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-shell-'));
    const git = (...args: string[]) =>
      execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', '-C', root, ...args], {
        env: { ...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@example.invalid', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@example.invalid' },
        stdio: 'ignore',
      });
    const key = 'sk_' + 'live_' + 'Q7mZ2xV9aL4pR8tW3nK6bY1cD5fH0jSe';
    git('init');
    fs.writeFileSync(path.join(root, 'package.json'), '{"name":"t","dependencies":{"firebase":"^10"}}');
    fs.writeFileSync(path.join(root, 'pay.js'), `const stripe = require('stripe')('${key}');\n`);
    fs.appendFileSync(path.join(root, 'pay.js'), `const token = '${'ghp_' + 'Zk4Tq9Lm2Xv7Bn5Rw8Hs3Jd6Fp1Gc0YaQe2U'}';\n`);
    git('add', '.');
    git('commit', '-m', 'add payment');
    fs.writeFileSync(path.join(root, 'pay.js'), "const stripe = require('stripe')(process.env.STRIPE_KEY);\n");
    fs.writeFileSync(
      path.join(root, 'firestore.rules'),
      "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n",
    );
    git('add', '.');
    git('commit', '-m', 'use env');

    const out = await session(root, ['parse', 'issues', 'exit']);
    expect(out).toMatch(/open: [1-9]\d* crit/);
    expect(out).toMatch(/git history/);
    expect(out).toMatch(/firestore\.rules/);
    // Two kinds of secret from one file stay two findings, so neither drops out of the checklist or the score.
    const history = (await scanGitHistory(root)).findings;
    expect(history).toHaveLength(2);
    expect(new Set(history.map((f) => f.id)).size).toBe(2);
  }, 30000);
});
