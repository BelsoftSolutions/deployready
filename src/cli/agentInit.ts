/**
 * `deployready init --agent [path]` (also `deployready agent-init [path]`): write a short DeployReady
 * section into the project's coding-agent rule files so the agent runs DeployReady on its own.
 *
 * Safety: only text between the DeployReady markers is ever replaced; text outside is never touched
 * and line endings (LF/CRLF) are kept. Existing files are backed up before a change. Re-running is
 * a no-op (byte-identical). `--dry-run` / `--print` write nothing.
 */
import * as fs from 'fs';
import * as path from 'path';
import type { Command } from 'commander';
import { AGENT_END, AGENT_START, CURSOR_FRONTMATTER, guardrailBlock, guardrailLines } from '../agent/guardrail';
import { Onboarding } from './Onboarding';
import { logger } from '../utils/logger';

export type AgentFileAction = 'created' | 'updated' | 'unchanged' | 'would-create' | 'would-update' | 'error';

export interface AgentFileResult {
  /** Repo-relative, posix separators. */
  file: string;
  action: AgentFileAction;
  backup?: string;
  message?: string;
}

export interface AgentInitOptions {
  dryRun?: boolean;
}

interface Target {
  rel: string;
  /** Create the file when it does not exist (otherwise only update an existing one). */
  create: boolean;
  /** Text placed above the block in a newly created file. */
  header?: readonly string[];
}

function exists(root: string, rel: string): boolean {
  return fs.existsSync(path.join(root, ...rel.split('/')));
}

/** Which rule files to write: AGENTS.md always; the others only when that tool's marker file/dir exists. */
export function agentTargets(root: string): Target[] {
  const targets: Target[] = [{ rel: 'AGENTS.md', create: true }];
  if (exists(root, 'CLAUDE.md') || exists(root, '.claude')) targets.push({ rel: 'CLAUDE.md', create: true });
  if (exists(root, '.cursor') || exists(root, '.cursorrules') || exists(root, '.cursor/rules/deployready.mdc')) {
    targets.push({ rel: '.cursor/rules/deployready.mdc', create: true, header: CURSOR_FRONTMATTER });
  }
  if (exists(root, '.github/copilot-instructions.md')) targets.push({ rel: '.github/copilot-instructions.md', create: false });
  if (exists(root, '.windsurfrules')) targets.push({ rel: '.windsurfrules', create: false });
  return targets;
}

/**
 * Pure: the new text for a file. `current` is undefined for a file that does not exist.
 * Replaces the marked section, or appends one; never alters text outside the markers.
 */
export function applySection(current: string | undefined, header?: readonly string[]): string {
  if (current === undefined) {
    const lines = [...(header ?? []), ...(header ? [''] : []), ...guardrailLines()];
    return lines.join('\n') + '\n';
  }
  const eol = current.includes('\r\n') ? '\r\n' : '\n';
  const block = guardrailBlock(eol);
  const start = current.indexOf(AGENT_START);
  if (start >= 0) {
    const endAt = current.indexOf(AGENT_END, start);
    if (endAt < 0) throw new Error(`found "${AGENT_START}" without "${AGENT_END}"; fix or remove it by hand, nothing was changed`);
    return current.slice(0, start) + block + current.slice(endAt + AGENT_END.length);
  }
  if (current.trim() === '') return block + eol;
  const needsBreak = current.endsWith('\n') ? '' : eol;
  return `${current}${needsBreak}${eol}${block}${eol}`;
}

function backupFile(root: string, rel: string, original: Buffer, stamp: string): string {
  const relBackup = path.posix.join('.deployready', 'backups', `agent-init-${stamp}`, rel);
  const abs = path.join(root, ...relBackup.split('/'));
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, original);
  return relBackup;
}

export function runAgentInit(rootArg: string, opts: AgentInitOptions = {}): AgentFileResult[] {
  const root = path.resolve(rootArg);
  if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) throw new Error(`Not a directory: ${rootArg}`);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const results: AgentFileResult[] = [];
  for (const t of agentTargets(root)) {
    const abs = path.join(root, ...t.rel.split('/'));
    try {
      const raw = fs.existsSync(abs) ? fs.readFileSync(abs) : undefined;
      if (raw === undefined && !t.create) continue;
      const next = applySection(raw?.toString('utf8'), t.header);
      if (raw !== undefined && next === raw.toString('utf8')) {
        results.push({ file: t.rel, action: 'unchanged' });
        continue;
      }
      if (opts.dryRun) {
        results.push({ file: t.rel, action: raw === undefined ? 'would-create' : 'would-update' });
        continue;
      }
      let backup: string | undefined;
      if (raw !== undefined) backup = backupFile(root, t.rel, raw, stamp);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, next);
      results.push({ file: t.rel, action: raw === undefined ? 'created' : 'updated', ...(backup ? { backup } : {}) });
    } catch (err) {
      results.push({ file: t.rel, action: 'error', message: (err as Error).message });
    }
  }
  return results;
}

function report(results: AgentFileResult[]): void {
  for (const r of results) {
    const note = r.backup ? ` (backup: ${r.backup})` : r.message ? `: ${r.message}` : '';
    logger.info(`${r.action.padEnd(12)} ${r.file}${note}`);
  }
}

/** CLI body shared by `init --agent` and `agent-init`. Sets process.exitCode. */
export function agentInitCommand(rootArg: string, opts: { print?: boolean; dryRun?: boolean }): void {
  try {
    if (opts.print) {
      const root = path.resolve(rootArg);
      process.stdout.write(`${guardrailBlock()}\n`);
      logger.info(`Would be written (between the markers) to: ${agentTargets(root).map((t) => t.rel).join(', ')}. Nothing was written (--print).`);
      return;
    }
    const results = runAgentInit(rootArg, { dryRun: opts.dryRun === true });
    report(results);
    if (opts.dryRun) logger.info('Dry run: nothing was written.');
    if (results.some((r) => r.action === 'error')) process.exitCode = 1;
  } catch (err) {
    logger.error((err as Error).message || 'Unexpected error.');
    process.exitCode = 1;
  }
}

/**
 * Registers `deployready agent-init [path]` and adds `--agent [path]` to the existing `init` wizard
 * (without `--agent`, `init` behaves exactly as before). Call after `init` is defined.
 */
export function registerAgentInit(program: Command): void {
  program
    .command('agent-init')
    .description('Add a short DeployReady section to your coding agent rule files (AGENTS.md, CLAUDE.md, Cursor, Copilot, Windsurf)')
    .argument('[path]', 'project directory', '.')
    .option('--print', 'print the section that would be written; write nothing', false)
    .option('--dry-run', 'list the files that would change; write nothing', false)
    .action((p: string, opts: { print?: boolean; dryRun?: boolean }) => agentInitCommand(p, opts));

  const init = program.commands.find((c) => c.name() === 'init');
  if (!init) return;
  init
    .option('--agent [path]', 'instead of the wizard: add the DeployReady section to your coding agent rule files in [path] (default .)')
    .option('--print', 'with --agent: print the section; write nothing', false)
    .option('--dry-run', 'with --agent: list the files that would change; write nothing', false)
    .action(async (opts: { agent?: boolean | string; print?: boolean; dryRun?: boolean }) => {
      if (opts.agent !== undefined && opts.agent !== false) {
        agentInitCommand(typeof opts.agent === 'string' ? opts.agent : '.', opts);
        return;
      }
      try {
        await Onboarding.run();
      } catch (err) {
        logger.error((err as Error).message || 'Unexpected error.');
        process.exitCode = 1;
      }
    });
}
