import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { buildProgram } from '../src/cli/Commands';
import { Orchestrator } from '../src/core/Orchestrator';
import type { AnalyzeOptions } from '../src/core/Orchestrator';
import { QUICK_HIDDEN_RULES, selectQuickFindings, setDeepConfirm } from '../src/cli/modes';
import { renderQuickSummary } from '../src/ui/QuickSummary';
import type { Finding, ScanReport, Severity } from '../src/types';
import { withRelease } from '../src/core/releaseState';

const stack = { stack: 'express' as const, language: 'javascript' as const, evidence: [] };
function finding(rule: string, severity: Severity, file = 'src/a.ts', line = 1): Finding {
  return { id: `${rule}-${file}-${line}`, rule, title: `${rule} problem`, severity, category: 'security', source: 'static', description: 'd', recommendation: 'r', file, line };
}
function report(findings: Finding[]): ScanReport {
  const summary = { critical: 0, warning: 0, info: 0, total: findings.length };
  for (const f of findings) summary[f.severity]++;
  return withRelease({
    target: '.', startedAt: '', finishedAt: '', version: '0', stack,
    graph: { root: '.', stack, entryPoints: [], modules: [], routes: [], fileCount: 3 },
    findings, score: 80, summary,
    coverage: [{ id: 'static', kind: 'static', label: 'Static analysis', state: 'passed', reason: 'ran' }],
  }, {});
}

async function cli(args: string[], cwd?: string): Promise<{ out: string; err: string; code: number | undefined }> {
  const out: string[] = [], err: string[] = [];
  const l = jest.spyOn(console, 'log').mockImplementation((...a) => { out.push(a.join(' ')); });
  const e = jest.spyOn(console, 'error').mockImplementation((...a) => { err.push(a.join(' ')); });
  const w = jest.spyOn(console, 'warn').mockImplementation((...a) => { err.push(a.join(' ')); });
  const prev = process.cwd();
  process.exitCode = 0;
  try {
    if (cwd) process.chdir(cwd);
    await buildProgram().parseAsync(['node', 'deployready', ...args]);
    return { out: out.join('\n'), err: err.join('\n'), code: process.exitCode as number | undefined };
  } finally { process.chdir(prev); l.mockRestore(); e.mockRestore(); w.mockRestore(); process.exitCode = 0; }
}

function tmpProject(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w3-'));
  for (const [rel, body] of Object.entries(files)) {
    const p = path.join(dir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body);
  }
  return dir;
}

const VULN_APP = {
  'package.json': JSON.stringify({ name: 'x', version: '1.0.0', dependencies: { express: '^4.18.0' } }),
  'package-lock.json': JSON.stringify({ name: 'x', lockfileVersion: 3, packages: {} }),
  'server.js': "const express = require('express');\nconst app = express();\napp.get('/run', (req, res) => { res.send(eval(req.query.code)); });\napp.listen(3000);\n",
};
const CLEAN_APP = {
  'package.json': JSON.stringify({ name: 'x', version: '1.0.0' }),
  'index.js': 'console.log("hi");\n',
};

describe('quick selection (item 1, 2)', () => {
  it('shows criticals first, then high-confidence warnings, max 5; hides info and the QUICK_HIDDEN_RULES warnings', () => {
    const fs_ = [
      finding('info-a', 'info'), finding('xss-sink', 'warning'), finding('w1', 'warning', 'b.ts', 2),
      finding('c1', 'critical', 'c.ts', 3), finding('w2', 'warning'), finding('w3', 'warning', 'd.ts'), finding('w4', 'warning', 'e.ts'),
      finding('w5', 'warning', 'f.ts'), finding('w6', 'warning', 'g.ts'),
    ];
    const r = selectQuickFindings(fs_, { all: false });
    expect(r.shown).toHaveLength(5);
    expect(r.shown[0].rule).toBe('c1');
    expect(r.shown.every((f) => f.severity !== 'info' && !QUICK_HIDDEN_RULES.includes(f.rule))).toBe(true);
    expect(r.hidden).toBe(4);
  });
  it('seeds the hidden table with the three noisy rules', () => {
    expect(QUICK_HIDDEN_RULES).toEqual(expect.arrayContaining(['unscoped-list-query', 'possible-hardcoded-secret', 'xss-sink']));
  });
  it('--all shows every counted finding, ordered by severity, with nothing hidden', () => {
    const fs_ = [finding('info-a', 'info'), finding('xss-sink', 'warning'), finding('c1', 'critical'), finding('w1', 'warning', 'x.ts'), finding('w2', 'warning', 'y.ts'), finding('w3', 'warning', 'z.ts'), finding('w4', 'warning', 'q.ts')];
    const r = selectQuickFindings(fs_, { all: true });
    expect(r.shown).toHaveLength(7);
    expect(r.shown[0].severity).toBe('critical');
    expect(r.shown[r.shown.length - 1].severity).toBe('info');
    expect(r.hidden).toBe(0);
  });
  it('never counts AI suggestions or notes', () => {
    const note = { ...finding('n', 'info'), note: true };
    const ai = { ...finding('a', 'critical'), unverified: true };
    expect(selectQuickFindings([note, ai], { all: true }).shown).toHaveLength(0);
  });
});

describe('renderQuickSummary (item 1)', () => {
  it('is about 15 lines on a typical app and has header, state, counts, findings, next command', () => {
    const rep = report([finding('c1', 'critical', 'src/s.ts', 10), ...Array.from({ length: 12 }, (_, i) => finding('w' + i, i % 2 ? 'warning' : 'info', `src/f${i}.ts`, i + 1))]);
    const sel = selectQuickFindings(rep.findings, { all: false });
    const lines = renderQuickSummary(rep, { ...sel, all: false, notes: [] });
    expect(lines.length).toBeLessThanOrEqual(15);
    const text = lines.join('\n');
    expect(text).toMatch(/quick/i);
    expect(text).toMatch(/not run|will not/i);
    expect(text).toMatch(/NOT READY/);
    expect(text).toMatch(/1 critical/);
    expect(text).toContain('src/s.ts:10  c1  c1 problem');
    expect(text).toMatch(/\d+ more hidden, use --all/);
    expect(text).toMatch(/deployready (analyze --fix|--deep)/);
  });
  it('a clean report says READY and points at --deep', () => {
    const rep = report([]);
    const text = renderQuickSummary(rep, { shown: [], hidden: 0, all: false, notes: [] }).join('\n');
    expect(text).toMatch(/READY/);
    expect(text).toContain('deployready --deep');
    expect(text).not.toMatch(/more hidden/);
  });
});

describe('default command is quick (item 1, 5)', () => {
  it('no subcommand: prints the quick summary, notes the offline dependency skip when a lockfile exists, exit 2 when not-ready', async () => {
    const dir = tmpProject(VULN_APP);
    const r = await cli([dir]);
    expect(r.out).toMatch(/quick/i);
    expect(r.out).toMatch(/NOT READY/);
    expect(r.out).toContain('server.js:3');
    expect(r.out).toContain('skipped: offline quick mode, run `deployready --deep`');
    expect(r.out.split('\n').length).toBeLessThanOrEqual(20);
    expect(r.code).toBe(2);
  }, 60000);
  it('clean app with no lockfile: exit 0, no offline note', async () => {
    const dir = tmpProject(CLEAN_APP);
    const r = await cli([dir]);
    expect(r.out).toMatch(/READY/);
    expect(r.out).not.toContain('offline quick mode');
    expect(r.code).toBe(0);
  }, 60000);
  it('quick calls the scan with no AI, no dynamic, offline engines and no consent prompts', async () => {
    const spy = jest.spyOn(Orchestrator, 'analyze').mockResolvedValue(report([]));
    try {
      await cli(['.']);
      const o = spy.mock.calls[0][1] as AnalyzeOptions;
      expect(o).toMatchObject({ noAi: true, noDynamic: true, json: true, yes: true });
      expect(o.engines?.offline).toBe(true);
      expect(o.allowExternalAi).toBeFalsy();
    } finally { spy.mockRestore(); }
  });
  it('--all lists every finding (no hidden line)', async () => {
    const rep = report(Array.from({ length: 8 }, (_, i) => finding('r' + i, 'info', `f${i}.ts`, i + 1)));
    const spy = jest.spyOn(Orchestrator, 'analyze').mockResolvedValue(rep);
    try {
      const plain = await cli(['.']);
      expect(plain.out).toMatch(/8 more hidden, use --all/);
      const all = await cli(['.', '--all']);
      expect(all.out).not.toMatch(/more hidden/);
      for (let i = 0; i < 8; i++) expect(all.out).toContain(`f${i}.ts:${i + 1}`);
    } finally { spy.mockRestore(); }
  });
  it('the old shell stays reachable as `interactive`, and analyze flags are unchanged', () => {
    const p = buildProgram();
    expect(p.commands.map((c) => c.name())).toEqual(expect.arrayContaining(['interactive', 'analyze', 'quick']));
    const a = p.commands.find((c) => c.name() === 'analyze')!;
    const flags = a.options.map((o) => o.long);
    expect(flags).toEqual(expect.arrayContaining(['--yes', '--fix', '--no-dynamic', '--no-ai', '--json', '--sarif', '--baseline', '--fail-on', '--offline', '--no-deps']));
  });
});

describe('--ci (item 4)', () => {
  it('writes deployready.sarif, uses no prompts, exits 2 on not-ready', async () => {
    const dir = tmpProject(VULN_APP);
    const work = tmpProject({ 'keep': '' });
    const r = await cli([dir, '--ci', '--offline'], work);
    const sarif = path.join(work, 'deployready.sarif');
    expect(fs.existsSync(sarif)).toBe(true);
    expect(JSON.parse(fs.readFileSync(sarif, 'utf8')).version).toBe('2.1.0');
    expect(r.out).toMatch(/NOT READY/);
    expect(r.out).not.toMatch(/\u001b\[/);
    expect(r.code).toBe(2);
  }, 60000);
  it('passes yes + noAi + noDynamic and honours --baseline', async () => {
    const spy = jest.spyOn(Orchestrator, 'analyze').mockResolvedValue(report([finding('c1', 'critical', 'src/s.ts', 10)]));
    const work = tmpProject({ 'keep': '' });
    try {
      const base = path.join(work, 'base.json');
      // grandfather everything by writing a baseline from the same finding
      const { serializeBaseline } = await import('../src/core/CiGate');
      fs.writeFileSync(base, serializeBaseline(report([finding('c1', 'critical', 'src/s.ts', 10)]).findings, { root: '.' }));
      const r = await cli(['.', '--ci', '--baseline', base, '--sarif', path.join(work, 'x.sarif')], work);
      const o = spy.mock.calls[0][1] as AnalyzeOptions;
      expect(o).toMatchObject({ yes: true, noAi: true, noDynamic: true });
      expect(r.code).toBe(0);
      expect(r.out).toMatch(/READY WITH ACCEPTED RISKS/i);
      expect(fs.existsSync(path.join(work, 'x.sarif'))).toBe(true);
    } finally { spy.mockRestore(); }
  }, 60000);
});

describe('--deep (item 3)', () => {
  afterEach(() => setDeepConfirm(undefined));
  it('uses the analyze defaults (live checks and AI allowed, with their own prompts), network engines on when approved', async () => {
    setDeepConfirm(async () => true);
    const spy = jest.spyOn(Orchestrator, 'analyze').mockResolvedValue(report([]));
    try {
      await cli(['.', '--deep']);
      const o = spy.mock.calls[0][1] as AnalyzeOptions;
      expect(o.noDynamic).toBe(false);
      expect(o.noAi).toBe(false);
      expect(o.yes).toBeFalsy();
      expect(o.engines?.offline).toBe(false);
    } finally { spy.mockRestore(); }
  });
  it('declining the prompt keeps the run offline and without live checks', async () => {
    setDeepConfirm(async () => false);
    const spy = jest.spyOn(Orchestrator, 'analyze').mockResolvedValue(report([]));
    try {
      await cli(['.', '--deep']);
      const o = spy.mock.calls[0][1] as AnalyzeOptions;
      expect(o.noDynamic).toBe(true);
      expect(o.engines?.offline).toBe(true);
    } finally { spy.mockRestore(); }
  });
  it('--yes skips the prompt but never enables external AI or write probes', async () => {
    const confirm = jest.fn(async () => true);
    setDeepConfirm(confirm);
    const spy = jest.spyOn(Orchestrator, 'analyze').mockResolvedValue(report([]));
    try {
      await cli(['.', '--deep', '--yes']);
      const o = spy.mock.calls[0][1] as AnalyzeOptions;
      expect(confirm).not.toHaveBeenCalled();
      expect(o.yes).toBe(true);
      expect(o.allowExternalAi).toBeFalsy();
      expect(o.aggressive).toBeFalsy();
      expect(o.probeCommonPaths).toBeUndefined();
      expect(o.active).toBeFalsy();
    } finally { spy.mockRestore(); }
  });
  it('rejects --deep together with --ci', async () => {
    const r = await cli(['.', '--deep', '--ci']);
    expect(r.err).toMatch(/--deep.*--ci|--ci.*--deep/);
  });
});
