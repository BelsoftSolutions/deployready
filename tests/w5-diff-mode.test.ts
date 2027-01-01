import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { runDiff, importersOf } from '../src/cli/diffMode';
import { runHookCheck } from '../src/cli/hook';
import { changedFiles } from '../src/utils/gitDiff';

jest.setTimeout(120000);

const git = (cwd: string, ...args: string[]): string =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...args], { cwd, encoding: 'utf8', env: process.env });
const write = (root: string, rel: string, text: string): void => {
  fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  fs.writeFileSync(path.join(root, rel), text);
};
const OFFLINE = { engines: { noDeps: true, offline: true } };

function makeRepo(): string {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'w5-diff-')));
  git(root, 'init', '-q');
  write(root, 'package.json', JSON.stringify({ name: 'x', version: '1.0.0', dependencies: { express: '4.18.2' } }));
  write(root, 'src/util.js', 'exports.run = (code) => eval(code);\n'); // OLD finding, committed
  write(root, 'src/app.js', "const express = require('express');\nconst u = require('./util');\nconst app = express();\napp.get('/a', (req, res) => res.send(u.run('1')));\napp.listen(3000);\n");
  write(root, 'src/other.js', 'module.exports = 1;\n');
  git(root, 'add', '-A');
  git(root, 'commit', '-qm', 'init');
  return root;
}

describe('w5 diff mode', () => {
  it('reports only the new vulnerable line, not old findings, and scans importers of changed modules', async () => {
    const root = makeRepo();
    write(root, 'src/other.js', 'module.exports = 1;\nexports.bad = (s) => eval(s);\n');
    write(root, 'src/util.js', 'exports.run = (code) => eval(code);\n// touched\n');
    const r = await runDiff(root, { base: 'HEAD', analyze: OFFLINE }, true);
    expect(r.comparedToBase).toBe(true);
    expect(r.changed).toEqual(['src/other.js', 'src/util.js']);
    expect(r.scanned).toContain('src/app.js'); // importer of the changed util.js
    const where = r.findings.map((f) => `${f.file}:${f.line}`);
    expect(where).toEqual(['src/other.js:2']); // util.js' old eval is grandfathered by the base comparison
  });

  it('a clean change yields no findings, and no change scans nothing', async () => {
    const root = makeRepo();
    expect((await runDiff(root, { base: 'HEAD', analyze: OFFLINE }, true)).findings).toEqual([]);
    write(root, 'src/other.js', 'module.exports = 2;\n');
    expect((await runDiff(root, { base: 'HEAD', analyze: OFFLINE }, true)).findings).toEqual([]);
  });

  it('compares against a branch ref (base...HEAD)', async () => {
    const root = makeRepo();
    const main = git(root, 'rev-parse', '--abbrev-ref', 'HEAD').trim();
    git(root, 'checkout', '-q', '-b', 'feature');
    write(root, 'src/other.js', 'exports.bad = (s) => eval(s);\n');
    git(root, 'add', '-A');
    git(root, 'commit', '-qm', 'feature');
    const r = await runDiff(root, { base: main, analyze: OFFLINE }, true);
    expect(r.findings.map((f) => `${f.file}:${f.line}`)).toEqual(['src/other.js:1']);
    expect(fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith('deployready-base-') && fs.existsSync(path.join(os.tmpdir(), n, 'tree', 'src', 'other.js')))).toEqual([]);
    expect(git(root, 'worktree', 'list').trim().split('\n')).toHaveLength(1); // temp worktree cleaned up
  });

  it('--staged sees only the index', async () => {
    const root = makeRepo();
    write(root, 'src/other.js', 'exports.bad = (s) => eval(s);\n');
    write(root, 'src/unstaged.js', 'exports.z = (s) => eval(s);\n');
    git(root, 'add', 'src/other.js');
    const staged = (await changedFiles(root, 'HEAD', true)).files;
    expect(staged).toEqual(['src/other.js']);
    const r = await runDiff(root, { base: 'HEAD', staged: true, analyze: OFFLINE }, true);
    expect(r.findings.map((f) => f.file)).toEqual(['src/other.js']);
  });

  it('scans staged content after a file is edited again in the working tree', async () => {
    const root = makeRepo();
    try {
      write(root, 'src/other.js', 'exports.bad = (s) => eval(s);\n');
      git(root, 'add', 'src/other.js');
      write(root, 'src/other.js', 'module.exports = 2;\n');
      const before = git(root, 'status', '--porcelain');
      const r = await runDiff(root, { base: 'HEAD', staged: true, analyze: OFFLINE }, true);
      expect(r.findings.map((f) => f.file)).toEqual(['src/other.js']);
      expect(r.report?.target).toBe(root);
      expect(r.report?.graph.root).toBe(root);
      expect(git(root, 'status', '--porcelain')).toBe(before);
      expect(git(root, 'show', ':src/other.js')).toContain('eval(s)');
      expect(fs.readFileSync(path.join(root, 'src/other.js'), 'utf8')).toBe('module.exports = 2;\n');
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });

  it('does not report an unstaged edit to a clean staged file', async () => {
    const root = makeRepo();
    try {
      write(root, 'src/other.js', 'module.exports = 2;\n');
      git(root, 'add', 'src/other.js');
      write(root, 'src/other.js', 'exports.bad = (s) => eval(s);\n');
      const r = await runDiff(root, { base: 'HEAD', staged: true, analyze: OFFLINE }, true);
      expect(r.findings).toEqual([]);
      const unstaged = await runDiff(root, { base: 'HEAD', analyze: OFFLINE }, true);
      expect(unstaged.findings.map((f) => f.file)).toEqual(['src/other.js']);
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });

  it('scans a staged new file even if its working-tree copy was removed', async () => {
    const root = makeRepo();
    try {
      write(root, 'src/new.js', 'exports.bad = (s) => eval(s);\n');
      git(root, 'add', 'src/new.js');
      fs.unlinkSync(path.join(root, 'src/new.js'));
      const r = await runDiff(root, { base: 'HEAD', staged: true, analyze: OFFLINE }, true);
      expect(r.changed).toEqual(['src/new.js']);
      expect(r.findings.map((f) => f.file)).toEqual(['src/new.js']);
      expect(fs.existsSync(path.join(root, 'src/new.js'))).toBe(false);
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });

  it('uses the active alternate index and leaves both indexes untouched', async () => {
    const root = makeRepo();
    const alternate = path.join(root, '.git', 'alternate-index');
    const previous = process.env.GIT_INDEX_FILE;
    try {
      fs.copyFileSync(path.join(root, '.git', 'index'), alternate);
      process.env.GIT_INDEX_FILE = alternate;
      write(root, 'src/other.js', 'exports.bad = (s) => eval(s);\n');
      git(root, 'add', 'src/other.js');
      write(root, 'src/other.js', 'module.exports = 2;\n');
      expect(git(root, 'show', ':src/other.js')).toContain('eval(s)');
      const indexBefore = fs.readFileSync(alternate);
      const defaultBefore = fs.readFileSync(path.join(root, '.git', 'index'));
      const r = await runDiff(root, { base: 'HEAD', staged: true, analyze: OFFLINE }, true);
      expect(r.findings.map((f) => f.file)).toEqual(['src/other.js']);
      expect(fs.readFileSync(alternate)).toEqual(indexBefore);
      expect(fs.readFileSync(path.join(root, '.git', 'index'))).toEqual(defaultBefore);
    } finally {
      if (previous === undefined) delete process.env.GIT_INDEX_FILE;
      else process.env.GIT_INDEX_FILE = previous;
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it('keeps file and report paths relative to a nested project root', async () => {
    const root = makeRepo();
    try {
      write(root, 'packages/app/package.json', JSON.stringify({ name: 'nested', version: '1.0.0' }));
      write(root, 'packages/app/src/other.js', 'module.exports = 1;\n');
      git(root, 'add', '-A');
      git(root, 'commit', '-qm', 'nested project');
      write(root, 'packages/app/src/other.js', 'exports.bad = (s) => eval(s);\n');
      git(root, 'add', 'packages/app/src/other.js');
      write(root, 'packages/app/src/other.js', 'module.exports = 2;\n');
      const project = path.join(root, 'packages/app');
      const r = await runDiff(project, { base: 'HEAD', staged: true, analyze: OFFLINE }, true);
      expect(r.changed).toEqual(['src/other.js']);
      expect(r.findings.map((f) => f.file)).toEqual(['src/other.js']);
      expect(r.report?.target).toBe(project);
    } finally { fs.rmSync(root, { recursive: true, force: true }); }
  });

  it('outside a git repository: full scan with a note, never throws', async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'w5-nogit-')));
    write(dir, 'a.js', 'exports.bad = (s) => eval(s);\n');
    const r = await runDiff(dir, { base: 'HEAD', analyze: OFFLINE }, true);
    expect(r.notRepo).toBe(true);
    expect(r.notes.join(' ')).toContain('not a git repository, running a full scan');
    expect(r.findings.length).toBeGreaterThan(0);
  });

  it('importersOf is one level and capped', () => {
    const mods = Array.from({ length: 300 }, (_, i) => ({ file: `i${i}.js`, imports: ['c.js'], exports: [], isRoute: false }));
    mods.push({ file: 'deep.js', imports: ['i0.js'], exports: [], isRoute: false });
    const out = importersOf(mods, new Set(['c.js']));
    expect(out).toHaveLength(200);
    expect(out).not.toContain('deep.js');
  });

  it('hook check: blocks on a new critical in staged files, passes otherwise', async () => {
    const root = makeRepo();
    write(root, 'src/other.js', 'module.exports = 3;\n');
    git(root, 'add', '-A');
    expect(await runHookCheck(root)).toBe(0);
    git(root, 'commit', '-qm', 'ok');
    write(root, 'src/other.js', 'exports.bad = (s) => eval(s);\n');
    git(root, 'add', '-A');
    const err = jest.spyOn(process.stderr, 'write').mockImplementation(() => true);
    try {
      expect(await runHookCheck(root)).toBe(1);
      const text = err.mock.calls.map((c) => String(c[0])).join('');
      expect(text).toContain('src/other.js:1');
      expect(text).toContain('git commit --no-verify');
      expect(text.trim().split('\n').length).toBeLessThanOrEqual(10);
    } finally { err.mockRestore(); }
  });

  it('hook check never blocks outside a repo or on tool errors', async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'w5-nogit-')));
    write(dir, 'a.js', 'exports.bad = (s) => eval(s);\n');
    expect(await runHookCheck(dir)).toBe(0);
    expect(await runHookCheck(path.join(dir, 'does-not-exist'))).toBe(0);
  });
});
