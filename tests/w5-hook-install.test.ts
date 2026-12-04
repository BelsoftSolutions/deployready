import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { hookScript, hookStatus, installHook, uninstallHook, hookInfo, HOOK_MARKER, BACKUP_NAME } from '../src/cli/hook';

const git = (cwd: string, ...args: string[]): string => execFileSync('git', args, { cwd, encoding: 'utf8' });
function repo(): string {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'w5-hook-')));
  git(root, 'init', '-q');
  return root;
}
const hookFile = (root: string): string => path.join(root, '.git', 'hooks', 'pre-commit');

describe('w5 hook install', () => {
  beforeEach(() => { jest.spyOn(console, 'log').mockImplementation(() => undefined); jest.spyOn(console, 'warn').mockImplementation(() => undefined); jest.spyOn(console, 'error').mockImplementation(() => undefined); });
  afterEach(() => jest.restoreAllMocks());

  it('script is POSIX sh with LF endings, bypass-safe when the tool is missing', () => {
    const s = hookScript();
    expect(s.startsWith('#!/bin/sh\n')).toBe(true);
    expect(s).not.toContain('\r');
    expect(s).toContain('npx --no-install deployready --diff --staged --hook');
    expect(s).toContain('exit 0');
    expect(s).toContain(HOOK_MARKER);
  });

  it('install, status, idempotent reinstall, uninstall', async () => {
    const root = repo();
    expect((await hookInfo(root))?.state).toBe('not-installed');
    expect(await installHook(root)).toBe(0);
    expect(fs.readFileSync(hookFile(root), 'utf8')).toBe(hookScript());
    if (process.platform !== 'win32') expect(fs.statSync(hookFile(root)).mode & 0o111).not.toBe(0);
    expect((await hookInfo(root))?.state).toBe('installed');
    expect(await hookStatus(root)).toBe(0);
    expect(await installHook(root)).toBe(0);
    expect(await uninstallHook(root)).toBe(0);
    expect(fs.existsSync(hookFile(root))).toBe(false);
    expect(await uninstallHook(root)).toBe(0);
  });

  it('never overwrites a foreign hook without --force; --force backs it up and uninstall restores it', async () => {
    const root = repo();
    fs.mkdirSync(path.dirname(hookFile(root)), { recursive: true });
    fs.writeFileSync(hookFile(root), '#!/bin/sh\necho mine\n');
    expect(await installHook(root)).toBe(1);
    expect(fs.readFileSync(hookFile(root), 'utf8')).toBe('#!/bin/sh\necho mine\n');
    expect(await uninstallHook(root)).toBe(1);
    expect(fs.readFileSync(hookFile(root), 'utf8')).toBe('#!/bin/sh\necho mine\n');
    expect(await installHook(root, true)).toBe(0);
    expect(fs.readFileSync(path.join(root, '.git', 'hooks', BACKUP_NAME), 'utf8')).toBe('#!/bin/sh\necho mine\n');
    expect(await uninstallHook(root)).toBe(0);
    expect(fs.readFileSync(hookFile(root), 'utf8')).toBe('#!/bin/sh\necho mine\n');
  });

  it('respects core.hooksPath (relative and absolute)', async () => {
    const root = repo();
    git(root, 'config', 'core.hooksPath', '.githooks');
    expect(await installHook(root)).toBe(0);
    expect(fs.existsSync(path.join(root, '.githooks', 'pre-commit'))).toBe(true);
    expect(fs.existsSync(hookFile(root))).toBe(false);
    const abs = fs.mkdtempSync(path.join(os.tmpdir(), 'w5-hp-'));
    git(root, 'config', 'core.hooksPath', abs);
    expect(await installHook(root)).toBe(0);
    expect(fs.existsSync(path.join(abs, 'pre-commit'))).toBe(true);
  });

  it('outside a repository it reports, never throws', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'w5-nohook-'));
    expect(await installHook(dir)).toBe(1);
    expect(await hookStatus(dir)).toBe(1);
  });

  it('the installed hook runs under sh: passes (exit 0) when deployready is not installed', () => {
    if (process.platform === 'win32') return;
    const root = repo();
    const f = path.join(root, 'h.sh');
    fs.writeFileSync(f, hookScript());
    const r = execFileSync('sh', [f], { cwd: root, encoding: 'utf8', env: { ...process.env, PATH: '/usr/bin:/bin' }, stdio: ['ignore', 'pipe', 'pipe'] });
    expect(r).toBe('');
  });
});
