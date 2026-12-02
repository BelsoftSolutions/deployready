import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { buildProgram } from '../src/cli/Commands';
import { resolveFailOn, gateLine } from '../src/core/CiGate';
import { runMode } from '../src/cli/modes';
import { applySafeFixes } from '../src/mcp/fixes';
import { Orchestrator } from '../src/core/Orchestrator';
import { toSarif } from '../src/ui/Sarif';
import { ExportManager } from '../src/ui/ExportManager';

const tmp = (): string => fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w2a-')));
const put = (root: string, rel: string, body: string): void => {
  fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  fs.writeFileSync(path.join(root, rel), body);
};
const git = (root: string, ...args: string[]): string =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', '-C', root, ...args], { encoding: 'utf8' });

/** Critical: TLS verification off. Info only: md5. Clean: nothing. */
function criticalApp(): string {
  const r = tmp();
  put(r, 'package.json', '{"name":"c"}');
  put(r, 'server.js', "const https = require('https')\nmodule.exports = new https.Agent({ rejectUnauthorized: false })\n");
  return r;
}
function infoApp(): string {
  const r = tmp();
  put(r, 'package.json', '{"name":"i"}');
  put(r, 'a.js', "const h = require('crypto').createHash('md5');\n");
  return r;
}

async function analyze(root: string, ...args: string[]): Promise<{ json: any; code: number }> {
  const chunks: string[] = [];
  jest.spyOn(process.stdout, 'write').mockImplementation(((s: string) => (chunks.push(String(s)), true)) as never);
  jest.spyOn(console, 'error').mockImplementation(() => undefined);
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
  jest.spyOn(console, 'log').mockImplementation(() => undefined);
  process.exitCode = 0;
  await buildProgram().parseAsync(['node', 'deployready', 'analyze', root, '--no-ai', '--no-dynamic', '--offline', ...args]);
  const code = Number(process.exitCode ?? 0);
  let json: any;
  try { json = JSON.parse(chunks.join('')); } catch { json = undefined; }
  return { json, code };
}

afterEach(() => {
  jest.restoreAllMocks();
  process.exitCode = 0;
});

describe('CI gate defaults (P0.4)', () => {
  it('resolveFailOn: machine output and --ci default to critical, explicit always wins', () => {
    expect(resolveFailOn(undefined, { json: true })).toEqual({ failOn: 'critical', explicit: false });
    expect(resolveFailOn(undefined, { sarif: true }).failOn).toBe('critical');
    expect(resolveFailOn(undefined, { ci: true }).failOn).toBe('critical');
    expect(resolveFailOn(undefined, {})).toEqual({ failOn: 'none', explicit: false });
    expect(resolveFailOn('none', { json: true })).toEqual({ failOn: 'none', explicit: true });
    expect(resolveFailOn('warning', { ci: true }).failOn).toBe('warning');
  });

  it('gateLine names the critical count and the CI hint', () => {
    expect(gateLine({ critical: 2, warning: 0, info: 0, total: 2 })).toMatch(/Gate: FAIL \(2 critical\).*--ci/);
    expect(gateLine({ critical: 0, warning: 3, info: 0, total: 3 })).toMatch(/Gate: PASS/);
  });

  it('analyze --json on a critical fixture: passed false, failOn critical, exit 2 (snapshot of the gate fields)', async () => {
    const { json, code } = await analyze(criticalApp(), '--json');
    expect({ failOn: json.failOn, passed: json.passed, critical: json.summary.critical > 0 }).toMatchInlineSnapshot(`
      {
        "critical": true,
        "failOn": "critical",
        "passed": false,
      }
    `);
    expect(code).toBe(2);
  });

  it('analyze --json on an info-only fixture exits 0 with passed true', async () => {
    const { json, code } = await analyze(infoApp(), '--json');
    expect(json.summary.critical).toBe(0);
    expect(json.summary.info).toBeGreaterThan(0);
    expect(json.passed).toBe(true);
    expect(code).toBe(0);
  });

  it('--sarif defaults to the critical gate; --fail-on none opts out', async () => {
    const root = criticalApp();
    expect((await analyze(root, '--sarif', path.join(root, 'o.sarif'))).code).toBe(2);
    const out = await analyze(root, '--json', '--fail-on', 'none');
    expect(out.code).toBe(0);
    expect(out.json.failOn).toBe('none');
    expect(out.json.passed).toBe(true);
  });

  it('a plain interactive run exits 0 and prints one Gate line', async () => {
    const root = criticalApp();
    const lines: string[] = [];
    jest.spyOn(console, 'log').mockImplementation(((s: unknown) => void lines.push(String(s))) as never);
    jest.spyOn(console, 'error').mockImplementation(() => undefined);
    jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    jest.spyOn(process.stdout, 'write').mockImplementation((() => true) as never);
    await buildProgram().parseAsync(['node', 'deployready', 'analyze', root, '--no-ai', '--no-dynamic', '--offline']);
    expect(process.exitCode ?? 0).toBe(0);
    expect(lines.filter((l) => l.startsWith('Gate:'))).toHaveLength(1);
    expect(lines.join('\n')).toMatch(/Gate: FAIL \(\d+ critical\)/);
  });

  it('--ci mode (runMode): exit 2 on a critical, 0 when clean, 0 with --fail-on none', async () => {
    jest.spyOn(console, 'log').mockImplementation(() => undefined);
    const cwd = process.cwd();
    const work = tmp();
    process.chdir(work); // deployready.sarif lands in the cwd
    try {
      process.exitCode = 0;
      await runMode(criticalApp(), { ci: true, offline: true });
      expect(process.exitCode).toBe(2);
      process.exitCode = 0;
      await runMode(infoApp(), { ci: true, offline: true });
      expect(process.exitCode ?? 0).toBe(0);
      process.exitCode = 0;
      await runMode(criticalApp(), { ci: true, offline: true, failOn: 'none' });
      expect(process.exitCode ?? 0).toBe(0);
    } finally {
      process.chdir(cwd);
    }
  });
});

describe('honest --fix (P0.5)', () => {
  const FAKE = 'DB_PASSWORD=secret_dummy_value_for_tests_9f8e7d6c\n';

  function repoWithTrackedBackup(): string {
    const r = tmp();
    git(r, 'init', '-q');
    put(r, 'package.json', '{"name":"g"}');
    put(r, 'index.js', "console.log('hi')\n");
    put(r, '.env.backup', FAKE);
    git(r, 'add', '-A');
    git(r, 'commit', '-q', '-m', 'init');
    return r;
  }

  it('untracks and ignores a tracked .env.backup; re-scan no longer reports it as committed; working copy kept', async () => {
    const root = repoWithTrackedBackup();
    const before = await analyze(root, '--json', '--fail-on', 'none');
    expect(before.json.findings.some((f: any) => f.rule === 'env-not-ignored' && f.file === '.env.backup' && f.severity === 'critical')).toBe(true);

    const { json } = await analyze(root, '--json', '--fail-on', 'none', '--fix');
    expect(git(root, 'ls-files', '--', '.env.backup').trim()).toBe('');
    expect(fs.readFileSync(path.join(root, '.env.backup'), 'utf8')).toBe(FAKE); // never deleted
    const ignore = fs.readFileSync(path.join(root, '.gitignore'), 'utf8');
    expect(ignore).toMatch(/^\.env\.\*$/m);
    expect(ignore).toMatch(/^!\.env\.example$/m);
    expect(git(root, 'check-ignore', '.env.backup').trim()).toBe('.env.backup');
    // no longer reported as tracked; only the history variant may remain, and --fix says so honestly
    const left = json.findings.filter((f: any) => f.rule === 'env-not-ignored');
    expect(left.every((f: any) => /history/i.test(f.title))).toBe(true);
    if (left.length) {
      expect(json.fix.verifiedFixed).toEqual([]);
      expect(json.fix.notFixed[0].reason).toMatch(/history/);
      expect(json.fix.notFixed[0].fixPrompt).toMatch(/git rm --cached/);
    } else {
      expect(json.fix.verifiedFixed.length).toBe(1);
      expect(json.fix.scoreAfter).toBeGreaterThan(json.fix.scoreBefore);
    }
  });

  it('prints "Fixed" only when the re-scan clears the finding, "Not fixed" otherwise', async () => {
    const out: string[] = [];
    const cap = ((s: unknown) => void out.push(String(s))) as never;
    // untracked .env in a plain folder: fix clears it
    const plain = tmp();
    put(plain, 'package.json', '{"name":"p"}');
    put(plain, '.env', FAKE);
    jest.spyOn(console, 'log').mockImplementation(cap);
    jest.spyOn(console, 'error').mockImplementation(cap);
    jest.spyOn(console, 'warn').mockImplementation(cap);
    jest.spyOn(process.stdout, 'write').mockImplementation(cap);
    jest.spyOn(process.stderr, 'write').mockImplementation(cap);
    await buildProgram().parseAsync(['node', 'deployready', 'analyze', plain, '--no-ai', '--no-dynamic', '--offline', '--yes', '--fix']);
    expect(out.join('')).toMatch(/Fixed: .*\.env/);
    expect(out.join('')).not.toMatch(/Not fixed/);

    out.length = 0;
    const root = repoWithTrackedBackup();
    await buildProgram().parseAsync(['node', 'deployready', 'analyze', root, '--no-ai', '--no-dynamic', '--offline', '--yes', '--fix']);
    const text = out.join('');
    expect(text).not.toMatch(/Fixed: /);
    expect(text).toMatch(/Not fixed: .*history/);
    expect(text).toMatch(/git rm --cached/);
  });

  it('a second fixture without a git repo is unchanged by git steps (no .git created)', async () => {
    const plain = tmp();
    put(plain, 'package.json', '{"name":"p"}');
    put(plain, '.env', FAKE);
    await analyze(plain, '--json', '--fail-on', 'none', '--fix');
    expect(fs.existsSync(path.join(plain, '.git'))).toBe(false);
    expect(fs.readFileSync(path.join(plain, '.env'), 'utf8')).toBe(FAKE);
    expect(fs.readFileSync(path.join(plain, '.gitignore'), 'utf8')).toMatch(/^\.env$/m);
  });

  it('never edits application source by default; --fix-source opts in', async () => {
    const root = infoApp();
    const src = fs.readFileSync(path.join(root, 'a.js'), 'utf8');
    const res = await analyze(root, '--json', '--fix');
    expect(fs.readFileSync(path.join(root, 'a.js'), 'utf8')).toBe(src);
    expect(res.json.fix.applied).toEqual([]);
    await analyze(root, '--json', '--fix', '--fix-source');
    expect(fs.readFileSync(path.join(root, 'a.js'), 'utf8')).toContain('sha256');
  });

  it('a payment-amount-only fixture still has no safe automatic fixes and the handler is untouched', async () => {
    const root = tmp();
    put(root, 'package.json', '{"name":"pay","dependencies":{"express":"4.18.0","stripe":"14.0.0"}}');
    const handler =
      "const express = require('express')\nconst app = express()\nconst stripe = require('stripe')(process.env.STRIPE_KEY)\n" +
      "app.post('/pay', async (req, res) => {\n  const s = await stripe.paymentIntents.create({ amount: req.body.amount, currency: 'usd' })\n  res.json(s)\n})\n";
    put(root, 'server.js', handler);
    const { json } = await analyze(root, '--json', '--fail-on', 'none', '--fix', '--fix-source');
    expect(json.fix.applied).toEqual([]);
    expect(fs.readFileSync(path.join(root, 'server.js'), 'utf8')).toBe(handler);
    expect(fs.existsSync(path.join(root, '.gitignore'))).toBe(false);
  });

  it('applySafeFixes with source:false skips line fixers', async () => {
    const root = infoApp();
    const report = await Orchestrator.analyze(root, { noAi: true, noDynamic: true, yes: true, json: true, engines: { offline: true } });
    const res = await applySafeFixes(root, report.findings, { source: false });
    expect(res.applied).toEqual([]);
  });
});

describe('redaction: fake-but-realistic secrets never reach any output', () => {
  // Built at runtime so no provider-shaped literal sits in the repo.
  const STRIPE = 'sk_' + 'live_' + 'Zq7Lm2Xv9Rt4Bn8Kc3Hd6Wp1';
  const PASS = 'Xk9' + '#mQ2!vL7p-fake';
  const DB = 'postgres://app_user:' + 'Zr8TnQ4wLp2VsK7m' + '@db.internal.example:5432/prod';

  it('--json, markdown and SARIF contain none of them', async () => {
    const root = tmp();
    put(root, 'package.json', '{"name":"s"}');
    put(root, 'config.js', `const stripeKey = "${STRIPE}";\nconst db = "${DB}";\nconst smtp = { auth: { user: "a@example.com", pass: "${PASS}" } };\n`);
    put(root, 'server.js', "const https = require('https')\nmodule.exports = new https.Agent({ rejectUnauthorized: false })\n");
    const { json } = await analyze(root, '--json', '--fail-on', 'none');
    expect(json.findings.length).toBeGreaterThan(0);
    const jsonText = JSON.stringify(json);
    const report = await Orchestrator.analyze(root, { noAi: true, noDynamic: true, yes: true, json: true, engines: { offline: true } });
    const sarifText = JSON.stringify(toSarif(report, '0.0.0'));
    const md = fs.readFileSync(await ExportManager.saveMarkdown(report, root), 'utf8');
    for (const [name, text] of [['json', jsonText], ['sarif', sarifText], ['markdown', md]] as const) {
      for (const secret of [STRIPE, 'Zr8TnQ4wLp2VsK7m', PASS]) {
        expect([name, text.includes(secret)]).toEqual([name, false]);
      }
    }
  });
});
