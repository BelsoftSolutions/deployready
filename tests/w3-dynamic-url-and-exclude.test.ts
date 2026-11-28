import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { expressProject, send, withApp } from './helpers/dummyApp';

jest.mock('../src/config/ConfigManager', () => ({
  ConfigManager: { exists: async () => true, load: async () => ({ defaultPorts: [], model: 'none' }) },
}));
jest.mock('inquirer', () => ({ prompt: jest.fn() }));

import { Orchestrator } from '../src/core/Orchestrator';
import { FileWalker } from '../src/utils/FileWalker';

const NON_INTERACTIVE = { yes: true, noAi: true, json: true, offline: true } as const;

afterEach(() => FileWalker.setExtraExcludes([]));

describe('--url targets the dynamic scan (w3 item 5)', () => {
  it('scans an app on a random port that is not in the default port list', async () => {
    const dir = expressProject(['app.get("/ping", (req, res) => res.send("ok"));']);
    await withApp((req, res) => send(res, 200, 'pong'), async (app) => {
      const port = Number(new URL(app.baseUrl).port);
      const base = await Orchestrator.analyze(dir, { ...NON_INTERACTIVE });
      expect(base.dynamic).toBeUndefined(); // no port to find: it is not in defaultPorts
      expect(base.coverage?.find((a) => a.kind === 'dynamic')?.state).toBe('untested');
      const r = await Orchestrator.analyze(dir, { ...NON_INTERACTIVE, url: `http://127.0.0.1:${port}` });
      expect(r.dynamic?.reachable).toBe(true);
      expect(r.dynamic?.baseUrl).toBe(`http://127.0.0.1:${port}`);
      expect(app.paths()).toContain('/ping');
    });
  });

  it('a --url nothing listens on is reported, not scanned', async () => {
    const dir = expressProject(['app.get("/ping", (req, res) => res.send("ok"));']);
    const r = await Orchestrator.analyze(dir, { ...NON_INTERACTIVE, url: 'http://127.0.0.1:1' });
    expect(r.dynamic).toBeUndefined();
    expect(r.coverage?.find((a) => a.kind === 'dynamic')?.reason).toMatch(/No server answered at http:\/\/127\.0\.0\.1:1/);
  });

  it('refuses a non-loopback --url', async () => {
    const dir = expressProject(['app.get("/ping", (req, res) => res.send("ok"));']);
    await expect(Orchestrator.analyze(dir, { ...NON_INTERACTIVE, url: 'https://example.com' })).rejects.toThrow(/loopback/i);
  });
});

const SECRET = 'AKIA' + 'IOSFODNN7' + 'EXAMPLE';
function proj(config?: unknown): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w3-ex-'));
  const w = (rel: string, c: string): void => { fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); fs.writeFileSync(path.join(dir, rel), c); };
  w('package.json', '{"dependencies":{"express":"4"}}');
  w('src/app.js', 'const express = require("express");\nconst app = express();\napp.get("/ping", (q, s) => s.send("ok"));\n');
  w('benchmark/case1/leak.js', `const key = "${SECRET}";\n`);
  w('benchmark/case1/data.json', `{"key":"${SECRET}"}\n`);
  w('tests/fixture.js', `const key = "${SECRET}";\n`);
  if (config) w('.deployready.json', JSON.stringify(config));
  return dir;
}

describe('exclude globs (w3 item 6)', () => {
  it('config exclude skips matching files, counts them, and reports the count in static coverage', async () => {
    const dir = proj({ exclude: ['benchmark/**', 'tests/'] });
    try {
      const walked = await FileWalker.walkWithStats(dir);
      expect(walked.files.map((f) => f.relPath)).toEqual(expect.arrayContaining(['src/app.js']));
      expect(walked.files.some((f) => /^(benchmark|tests)\//.test(f.relPath))).toBe(false);
      expect(walked.secretFiles.some((f) => f.relPath.startsWith('benchmark/'))).toBe(false);
      expect(walked.excludedCount).toBeGreaterThan(0);
      const r = await Orchestrator.analyze(dir, { ...NON_INTERACTIVE, noDynamic: true });
      expect(r.findings.some((f) => (f.file ?? '').startsWith('benchmark/') || (f.file ?? '').startsWith('tests/'))).toBe(false);
      expect(r.coverage?.filter((a) => a.kind === 'static').every((a) => /\d+ paths excluded by config/.test(a.reason))).toBe(true);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it('without an exclude those fixtures are reported (the test is meaningful)', async () => {
    const dir = proj();
    try {
      const r = await Orchestrator.analyze(dir, { ...NON_INTERACTIVE, noDynamic: true });
      expect(r.findings.some((f) => (f.file ?? '').startsWith('benchmark/') || (f.file ?? '').startsWith('tests/'))).toBe(true);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it('the --exclude option list works the same and excluded paths are never opened', async () => {
    const dir = proj();
    const fsp = require('fs/promises') as typeof import('fs/promises');
    const touched: string[] = [];
    const wrap = <K extends 'readFile' | 'stat' | 'realpath' | 'readdir'>(name: K) => {
      const orig = fsp[name] as (...a: unknown[]) => Promise<unknown>;
      return jest.spyOn(fsp, name as never).mockImplementation(((...a: unknown[]) => { touched.push(String(a[0])); return orig.apply(fsp, a); }) as never);
    };
    const spies = [wrap('readFile'), wrap('stat'), wrap('realpath'), wrap('readdir')];
    try {
      const r = await Orchestrator.analyze(dir, { ...NON_INTERACTIVE, noDynamic: true, exclude: ['benchmark/**', 'tests/**'] });
      expect(r.findings.some((f) => /^(benchmark|tests)\//.test(f.file ?? ''))).toBe(false);
      // Source files in excluded folders are never stat'ed, resolved or read. (src/firebase/static.ts runs its own
      // walk over *.json / *.rules; it is not covered here: see the w3 report.)
      const inside = touched.map((p) => p.replace(/\\/g, '/')).filter((p) => /\/(benchmark|tests)\/.+\.(js|ts)$/.test(p));
      expect(inside).toEqual([]);
      expect(r.graph.excludedCount).toBeGreaterThan(0);
    } finally { spies.forEach((s) => s.mockRestore()); fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it('a pattern that would hide the whole project is ignored (fails open)', async () => {
    const dir = proj({ exclude: ['**', '*'] });
    try {
      const walked = await FileWalker.walkWithStats(dir);
      expect(walked.files.length).toBeGreaterThan(0);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});
