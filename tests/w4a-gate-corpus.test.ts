/**
 * Gate corpus: one synthetic app per issue class (18) plus clean apps (must produce zero criticals).
 * Each case runs the built CLI exactly like a CI user would (`analyze --ci --json --offline --no-ai --no-dynamic`) and
 * asserts rule + severity + exit code, and that no secret value appears in the output.
 *
 * Secrets are never written literally: fixtures contain `__FAKE_*__` placeholders that are replaced at run time with
 * values built by concatenation. Git history and tracked files are created at run time.
 * Recall over the 18 classes is printed and must stay at or above 0.9. A case with `knownMiss: true` is documented as a
 * detection the scanner does not make yet; it is written as an expected failure so recall is measured honestly.
 */
import { execFileSync, spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

jest.setTimeout(180000);
const ROOT = path.resolve(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'deployready.js');
const CORPUS = path.join(__dirname, 'gate-corpus');

interface CaseSpec {
  /** Rule expected; null for clean apps. */
  rule: string | null;
  /** Severity the scanner reports today (after the proven-only critical tier). */
  severity?: 'critical' | 'warning' | 'info';
  /** Severity the evaluation asks for, when it differs from what is reported. */
  wantedSeverity?: string;
  extraArgs?: string[];
  knownMiss?: boolean;
  setup?: 'history';
}

const FAKE: Record<string, string> = {
  __FAKE_OPENAI__: 'sk-' + 'proj-' + 'Qx7Lm2Vb9Tn4Rk8Zc3Wd6Yh1Jf5Pg0Ae'.repeat(1),
  __FAKE_HEX__: ['9f3a', 'c71e', 'b2d8', '46a0', '5e1c', '8b97', 'd3f2', '70a4'].join(''),
  __FAKE_SMTP__: 'Kp4' + 'vX9' + 'mQ2' + 'zL7' + 'wR5',
  __FAKE_STRIPE__: 'sk_' + 'live_' + '4eC39HqLyjWDarjtT1zdp7dc',
  __FAKE_HISTORY__: 'sk_' + 'live_' + '51HxYz3KpQ8mWv2NtR6bLdJc',
};

function substitute(text: string): string {
  let out = text;
  for (const [k, v] of Object.entries(FAKE)) out = out.split(k).join(v);
  return out;
}

function copyTree(src: string, dest: string): void {
  fs.mkdirSync(dest, { recursive: true });
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    if (e.name === 'case.json') continue;
    const s = path.join(src, e.name);
    const d = path.join(dest, e.name === 'dot-env' ? '.env' : e.name);
    if (e.isDirectory()) copyTree(s, d);
    else fs.writeFileSync(d, substitute(fs.readFileSync(s, 'utf8')));
  }
}

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-c', 'commit.gpgsign=false', ...args], { cwd, stdio: 'ignore' });

interface Finding { rule: string; severity: string; wouldBe?: string }
interface Result { exit: number | null; findings: Finding[]; raw: string; failOn?: string; passed?: boolean }

function runCase(name: string, spec: CaseSpec): Result {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'gate-' + name.slice(0, 2) + '-'));
  const app = path.join(work, 'app');
  copyTree(path.join(CORPUS, name), app);
  git(app, 'init', '-q');
  if (spec.setup === 'history') {
    const f = path.join(app, 'src', 'config.js');
    fs.writeFileSync(f, `module.exports = { paymentSecret: "${FAKE.__FAKE_HISTORY__}" };\n`);
    git(app, 'add', '-A');
    git(app, 'commit', '-q', '-m', 'add config');
    fs.writeFileSync(f, 'module.exports = { paymentSecret: process.env.PAYMENT_SECRET };\n');
    git(app, 'add', '-A');
    git(app, 'commit', '-q', '-m', 'remove secret from head');
  } else {
    git(app, 'add', '-A', '-f');
    git(app, 'commit', '-q', '-m', 'init');
  }
  const extra = (spec.extraArgs ?? []).map((a) => (a.startsWith('@') ? path.join(app, a.slice(1)) : a));
  const r = spawnSync(process.execPath, [BIN, 'analyze', app, '--ci', '--json', '--offline', '--no-ai', '--no-dynamic', ...extra], {
    encoding: 'utf8',
    env: { ...process.env, NO_COLOR: '1', DO_NOT_TRACK: '1', DEPLOYREADY_HISTORY: '', HOME: work },
    timeout: 120000,
    maxBuffer: 1 << 26,
  });
  const raw = (r.stdout ?? '') + (r.stderr ?? '');
  let findings: Finding[] = [];
  let failOn: string | undefined;
  let passed: boolean | undefined;
  try {
    const rep = JSON.parse(r.stdout);
    findings = rep.findings ?? [];
    failOn = rep.failOn;
    passed = rep.passed;
  } catch {
    /* leave empty: the assertions below fail with the raw output attached */
  }
  return { exit: r.status, findings, raw, failOn, passed };
}

const specs: Record<string, CaseSpec> = JSON.parse(fs.readFileSync(path.join(CORPUS, 'cases.json'), 'utf8'));
const names = Object.keys(specs).sort();
const classes = names.filter((n) => specs[n].rule !== null);
const clean = names.filter((n) => specs[n].rule === null);
const results: Record<string, Result> = {};
const expectedExit = (spec: CaseSpec) => (spec.severity === 'critical' ? 2 : 0);

describe('gate corpus', () => {
  // The suite drives the compiled CLI; CI runs `npm test` without a prior build.
  beforeAll(() => {
    if (!fs.existsSync(path.join(ROOT, 'dist', 'index.js'))) {
      execFileSync(process.execPath, [require.resolve('typescript/bin/tsc'), '-p', 'tsconfig.json'], { cwd: ROOT, stdio: 'ignore' });
    }
  }, 300000);

  it('has 18 issue classes and 6 clean apps', () => {
    expect(classes).toHaveLength(18);
    expect(clean).toHaveLength(6);
  });

  describe.each(classes)('%s', (name) => {
    const spec = specs[name];
    const check = () => {
      const res = (results[name] ??= runCase(name, spec));
      const hit = res.findings.find((f) => f.rule === spec.rule && f.severity === spec.severity);
      expect({ rule: spec.rule, severity: spec.severity, found: !!hit, seen: res.findings.map((f) => `${f.severity}:${f.rule}`) }).toMatchObject({ found: true });
      const hasCritical = res.findings.some((f) => f.severity === 'critical');
      expect(res.exit).toBe(hasCritical ? 2 : 0);
      expect(res.exit).toBe(expectedExit(spec));
    };
    if (spec.knownMiss) it.failing(`known miss: ${spec.rule} (${spec.severity})`, check);
    else it(`reports ${spec.rule} as ${spec.severity} (exit ${expectedExit(spec)})`, check);

    it('never prints a secret value', () => {
      const res = (results[name] ??= runCase(name, spec));
      for (const v of Object.values(FAKE)) expect(res.raw).not.toContain(v);
    });
  });

  describe.each(clean)('%s', (name) => {
    it('produces zero criticals and exit 0', () => {
      const res = (results[name] ??= runCase(name, specs[name]));
      expect(res.findings.map((f) => `${f.severity}:${f.rule}`).filter((s) => s.startsWith('critical'))).toEqual([]);
      expect(res.exit).toBe(0);
      expect(res.passed).toBe(true);
      for (const v of Object.values(FAKE)) expect(res.raw).not.toContain(v);
    });
  });

  it('recall on the 18 classes is at least 0.9', () => {
    let caught = 0;
    const missed: string[] = [];
    const lines: string[] = [];
    for (const name of classes) {
      const spec = specs[name];
      const res = (results[name] ??= runCase(name, spec));
      const ok = res.findings.some((f) => f.rule === spec.rule && f.severity === spec.severity);
      if (ok) caught++;
      else missed.push(name);
      lines.push(`  ${ok ? 'caught' : 'MISSED'}  ${name}  ${spec.rule} / ${spec.severity}${spec.wantedSeverity ? ` (evaluation wants ${spec.wantedSeverity})` : ''}`);
    }
    const recall = caught / classes.length;
    // eslint-disable-next-line no-console
    console.log(`gate-corpus recall: ${caught}/${classes.length} = ${recall.toFixed(3)}\n${lines.join('\n')}`);
    const declared = classes.filter((n) => specs[n].knownMiss).sort();
    expect(missed.sort()).toEqual(declared);
    expect(recall).toBeGreaterThanOrEqual(0.9);
  });
});
