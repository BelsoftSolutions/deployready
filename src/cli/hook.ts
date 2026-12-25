/**
 * `deployready hook install|uninstall|status` and the pre-commit check itself.
 * The hook is a tiny POSIX sh script (LF line endings, works with Git for Windows' sh). It never blocks a
 * commit because the tool is missing or broken; it blocks only on NEW critical findings in staged files.
 */
import * as fs from 'fs';
import * as path from 'path';
import type { Command } from 'commander';
import { hooksDir } from '../utils/gitDiff';
import { logger } from '../utils/logger';
import { FileWalker } from '../utils/FileWalker';
import { hint } from '../utils/selfCommand';

export const HOOK_MARKER = '# deployready-hook v1 (managed by `deployready hook install`; remove with `deployready hook uninstall`)';
export const BACKUP_NAME = 'pre-commit.deployready-backup';

/** The hook text. Always LF. */
export function hookScript(): string {
  return [
    '#!/bin/sh',
    HOOK_MARKER,
    '# Blocks the commit only on NEW critical findings in staged files. Bypass once: git commit --no-verify',
    'if [ -x "./node_modules/.bin/deployready" ] || command -v deployready >/dev/null 2>&1; then',
    '  npx --no-install deployready --diff --staged --hook',
    '  exit $?',
    'fi',
    'echo "deployready: not installed here (npm i -D deployready), skipping the pre-commit check" >&2',
    'exit 0',
    '',
  ].join('\n');
}

export type HookState = 'not-installed' | 'installed' | 'foreign';

export interface HookInfo { state: HookState; file: string; dir: string }

export async function hookInfo(target: string): Promise<HookInfo | undefined> {
  const root = await FileWalker.resolveRoot(target);
  const h = await hooksDir(root);
  if (!h) return undefined;
  const file = path.join(h.dir, 'pre-commit');
  if (!fs.existsSync(file)) return { state: 'not-installed', file, dir: h.dir };
  const text = fs.readFileSync(file, 'utf8');
  return { state: text.includes(HOOK_MARKER) ? 'installed' : 'foreign', file, dir: h.dir };
}

export async function installHook(target: string, force = false): Promise<number> {
  const info = await hookInfo(target);
  if (!info) { logger.error('Not a git repository: nothing to install the hook into.'); return 1; }
  if (info.state === 'foreign') {
    if (!force) {
      logger.warn(`A pre-commit hook already exists at ${info.file} and is not DeployReady's, so it was left alone.`);
      logger.info([
        'To keep it and add DeployReady, call it from your hook, before your own checks, with this line:',
        '  npx --no-install deployready --diff --staged --hook || exit 1',
        `Or re-run with --force to back it up as ${BACKUP_NAME} and replace it.`,
      ].join('\n'));
      return 1;
    }
    let backup = path.join(info.dir, BACKUP_NAME);
    for (let i = 1; fs.existsSync(backup); i++) backup = path.join(info.dir, `${BACKUP_NAME}.${i}`);
    fs.renameSync(info.file, backup);
    logger.info(`Backed up the existing hook to ${backup}.`);
  }
  fs.mkdirSync(info.dir, { recursive: true });
  fs.writeFileSync(info.file, hookScript(), { encoding: 'utf8', mode: 0o755 });
  try { fs.chmodSync(info.file, 0o755); } catch { /* not supported (Windows) */ }
  logger.success(`Installed the pre-commit hook at ${info.file}. It blocks only new critical findings in staged files; bypass with git commit --no-verify.`);
  return 0;
}

export async function uninstallHook(target: string): Promise<number> {
  const info = await hookInfo(target);
  if (!info) { logger.error('Not a git repository.'); return 1; }
  if (info.state === 'not-installed') { logger.info('No pre-commit hook is installed.'); return 0; }
  if (info.state === 'foreign') { logger.warn(`${info.file} is not a DeployReady hook; left untouched.`); return 1; }
  fs.rmSync(info.file);
  const backup = path.join(info.dir, BACKUP_NAME);
  if (fs.existsSync(backup)) {
    fs.renameSync(backup, info.file);
    logger.info(`Restored your previous hook from ${BACKUP_NAME}.`);
  }
  logger.success('Removed the DeployReady pre-commit hook.');
  return 0;
}

export async function hookStatus(target: string): Promise<number> {
  const info = await hookInfo(target);
  if (!info) { logger.info('Not a git repository.'); return 1; }
  const msg: Record<HookState, string> = {
    'not-installed': hint(`Not installed (${info.file}). Run: deployready hook install`),
    installed: `Installed (${info.file}).`,
    foreign: hint(`A different pre-commit hook is present (${info.file}); DeployReady is not installed. See: deployready hook install`),
  };
  logger.info(msg[info.state]);
  return 0;
}

/** The pre-commit check: new critical findings in staged files block (exit 1); anything else, including errors, passes. */
export async function runHookCheck(target: string): Promise<number> {
  try {
    const { runDiff } = await import('./diffMode');
    const r = await runDiff(target, { base: 'HEAD', staged: true, analyze: { engines: { noDeps: true, offline: true } } }, true);
    if (r.notRepo) return 0;
    const staged = new Set(r.changed);
    const blocking = r.findings.filter((f) => f.severity === 'critical' && f.file && staged.has(f.file.replace(/\\/g, '/')));
    if (blocking.length === 0) return 0;
    const lines = [`deployready: ${blocking.length} new critical finding(s) in staged files, commit blocked:`];
    for (const f of blocking.slice(0, 8)) lines.push(`  ${f.file}:${f.line ?? 1} ${f.rule} ${f.title}`);
    if (blocking.length > 8) lines.push(hint(`  ...and ${blocking.length - 8} more (run: deployready --diff HEAD)`));
    lines.push('Bypass once with: git commit --no-verify');
    process.stderr.write(lines.slice(0, 10).join('\n') + '\n');
    return 1;
  } catch (err) {
    process.stderr.write(`deployready: check skipped (${(err as Error).message || 'error'}); not blocking the commit.\n`);
    return 0;
  }
}

export function registerHook(program: Command): void {
  const hook = program.command('hook').description('Pre-commit hook: block new critical findings in staged files (docs/HOOK.md)');
  const wrap = (fn: () => Promise<number>) => async (): Promise<void> => {
    try { process.exitCode = await fn(); } catch (err) { logger.error((err as Error).message); process.exitCode = 1; }
  };
  hook.command('install').description('Install .git/hooks/pre-commit (respects core.hooksPath; never overwrites a foreign hook)')
    .argument('[path]', 'path inside the repository', '.')
    .option('--force', 'back up a foreign pre-commit hook and replace it', false)
    .action((p: string, o: { force?: boolean }) => wrap(() => installHook(p, Boolean(o.force)))());
  hook.command('uninstall').description('Remove the DeployReady pre-commit hook (restores a backed-up hook)')
    .argument('[path]', 'path inside the repository', '.')
    .action((p: string) => wrap(() => uninstallHook(p))());
  hook.command('status').description('Show whether the pre-commit hook is installed')
    .argument('[path]', 'path inside the repository', '.')
    .action((p: string) => wrap(() => hookStatus(p))());
}
