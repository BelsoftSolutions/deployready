/**
 * Diff mode: `deployready --diff <base>` (also `analyze --diff <base>`, `--staged`, `--hook`).
 * Scans the project, keeps only findings that are NEW versus the base and that sit in a changed file,
 * in an importer of a changed file (one level up, capped), or on a route a changed file defines.
 * Registered through one line in Commands.ts; the options are attached to `quick` and `analyze` here.
 */
import * as path from 'path';
import type { Command } from 'commander';
import { Orchestrator, type AnalyzeOptions } from '../core/Orchestrator';
import { CodeParser } from '../parser/CodeParser';
import { clearFingerprintCache, fingerprintAll } from '../core/baselineFingerprint';
import { EXIT, resolveFailOn, shouldFail, summarize, toCiJson } from '../core/CiGate';
import { changedFiles, checkoutBase, checkoutIndex, repoTop } from '../utils/gitDiff';
import { FileWalker } from '../utils/FileWalker';
import { logger, setQuiet } from '../utils/logger';
import { renderJson } from '../ui/sanitize';
import { toSarif } from '../ui/Sarif';
import { getVersion } from '../utils/version';
import * as fs from 'fs';
import type { Finding, ModuleNode, ScanReport } from '../types';
import { registerHook, runHookCheck } from './hook';

export const IMPORTER_CAP = 200;

export interface DiffOptions {
  /** Ref to compare against; `HEAD` compares with the last commit (staged + unstaged + untracked). */
  base: string;
  /** Compare the index (what the next commit will contain) with HEAD. */
  staged?: boolean;
  analyze?: AnalyzeOptions;
}

export interface DiffResult {
  /** The full scan (all findings), or undefined when nothing changed. */
  report?: ScanReport;
  /** Findings to show: new versus the base, in scope. */
  findings: Finding[];
  changed: string[];
  /** Changed files plus their importers. */
  scanned: string[];
  base: string;
  /** False when the base tree could not be scanned (fallback: changed files only). */
  comparedToBase: boolean;
  notRepo: boolean;
  notes: string[];
}

/** Files that import any changed file (one level up), capped. */
export function importersOf(modules: ModuleNode[], changed: Set<string>): string[] {
  const out: string[] = [];
  for (const m of modules) {
    if (changed.has(m.file)) continue;
    if (m.imports.some((i) => changed.has(i))) out.push(m.file);
    if (out.length >= IMPORTER_CAP) break;
  }
  return out;
}

const norm = (p: string | undefined): string => (p ?? '').replace(/\\/g, '/').replace(/^\.\//, '');

async function quietly<T>(silent: boolean, fn: () => Promise<T>): Promise<T> {
  if (!silent) return fn();
  const w = process.stderr.write.bind(process.stderr);
  (process.stderr as unknown as { write: unknown }).write = (): boolean => true;
  try { return await fn(); } finally { (process.stderr as unknown as { write: unknown }).write = w; }
}

export async function runDiff(target: string, o: DiffOptions, silent = false): Promise<DiffResult> {
  const root = await FileWalker.resolveRoot(target);
  const analyzeOpts: AnalyzeOptions = { noAi: true, noDynamic: true, yes: true, json: true, ...o.analyze };
  const scan = (dir: string): Promise<ScanReport> => quietly(silent, () => Orchestrator.analyze(dir, analyzeOpts));
  const notes: string[] = [];
  clearFingerprintCache();

  if (!(await repoTop(root))) {
    const report = await scan(root);
    return { report, findings: report.findings, changed: [], scanned: [], base: o.base, comparedToBase: false, notRepo: true, notes: ['not a git repository, running a full scan'] };
  }

  const ch = await changedFiles(root, o.base, Boolean(o.staged));
  if (ch.files.length === 0) {
    return { findings: [], changed: [], scanned: [], base: ch.baseRef, comparedToBase: true, notRepo: false, notes: ['No changed files to scan.'] };
  }
  const snapshot = o.staged ? await checkoutIndex(root) : undefined;
  const scanRoot = snapshot?.root ?? root;
  try {
    const changed = new Set(ch.files);
    const graph = await CodeParser.analyze(scanRoot);
    const importers = importersOf(graph.modules, changed);
    if (importers.length >= IMPORTER_CAP) notes.push(`Importer scan capped at ${IMPORTER_CAP} files.`);
    const scope = new Set([...changed, ...importers]);
    const touchedPaths = [...new Set(graph.routes.filter((r) => changed.has(norm(r.file)) && r.path.length > 1).map((r) => r.path))];

    const report = await scan(scanRoot);
    const touchesRoute = (f: Finding): boolean => Boolean(f.endpoint) && touchedPaths.some((p) => (f.endpoint as string).includes(p));
    // Candidates: in a scanned file, on a touched route, or project-wide (no file; kept only if new vs base).
    const real = report.findings.filter((f) => !f.note && !f.unverified);
    const inScope = (f: Finding): boolean => Boolean(f.file) && scope.has(norm(f.file));
    const candidates = real.filter((f) => inScope(f) || touchesRoute(f) || !f.file);
    const fpOf = new Map(fingerprintAll(real, scanRoot).map((x) => [x.finding, x.fingerprint]));

    let comparedToBase = false;
    let result: Finding[];
    if (candidates.length === 0) {
      comparedToBase = true;
      result = [];
    } else {
      const baseTree = await checkoutBase(root, ch.baseRef);
      if (baseTree) {
        try {
          const baseReport = await scan(baseTree.root);
          clearFingerprintCache();
          const baseFps = new Set(fingerprintAll(baseReport.findings.filter((f) => !f.note && !f.unverified), baseTree.root).map((x) => x.fingerprint));
          result = candidates.filter((f) => !baseFps.has(fpOf.get(f) ?? ''));
          comparedToBase = true;
        } catch (e) {
          notes.push(`Could not scan the base (${(e as Error).message}); showing findings in changed files only.`);
          result = candidates.filter((f) => inScope(f));
        } finally {
          await baseTree.cleanup();
          clearFingerprintCache();
        }
      } else {
        notes.push(`Could not check out "${ch.baseRef}" to compare; showing all findings in changed files (not only new ones).`);
        result = candidates.filter((f) => inScope(f));
      }
    }
    // Keep paths in outputs tied to the user's project, not a deleted scratch tree.
    report.target = root;
    report.graph.root = root;
    return { report, findings: result, changed: ch.files, scanned: [...scope].sort(), base: ch.baseRef, comparedToBase, notRepo: false, notes };
  } finally {
    await snapshot?.cleanup();
    clearFingerprintCache();
  }
}

function render(r: DiffResult): string {
  const lines: string[] = [];
  for (const n of r.notes) lines.push(n);
  if (r.notRepo) {
    for (const f of r.findings) lines.push(`  ${f.severity.padEnd(8)} ${f.file ?? f.endpoint ?? '-'}${f.line ? ':' + f.line : ''} ${f.rule} ${f.title}`);
    return lines.join('\n') + '\n';
  }
  lines.push(`Diff mode vs ${r.base}: ${r.changed.length} changed file(s), ${r.scanned.length} scanned (with importers).`);
  if (r.findings.length === 0) lines.push('No new findings.');
  for (const f of r.findings) lines.push(`  ${f.severity.padEnd(8)} ${f.file ?? f.endpoint ?? '-'}${f.line ? ':' + f.line : ''} ${f.rule} ${f.title}`);
  return lines.join('\n') + '\n';
}

function flush(text: string): Promise<void> {
  return new Promise((resolve) => { process.stdout.write(text, () => resolve()); });
}

/** Entry used by the `--diff` / `--staged` / `--hook` options. Returns the process exit code. */
export async function diffCommand(target: string, opts: Record<string, unknown>): Promise<number> {
  const staged = Boolean(opts.staged);
  const base = typeof opts.diff === 'string' ? opts.diff : 'HEAD';
  const json = Boolean(opts.json);
  if (opts.hook) return runHookCheck(target);
  if (json) setQuiet(true);
  const failOn = resolveFailOn(opts.failOn as string | undefined, { json, sarif: Boolean(opts.sarif), ci: Boolean(opts.ci) }).failOn;
  const analyze: AnalyzeOptions = {
    engines: { noDeps: opts.deps === false, offline: Boolean(opts.offline), engines: opts.engines as string | undefined },
    exclude: (opts.exclude as string[] | undefined) ?? [],
  };
  const r = await runDiff(target, { base, staged, analyze }, json);
  const report = r.report;
  if (opts.sarif && report) {
    fs.writeFileSync(String(opts.sarif), JSON.stringify(toSarif({ ...report, findings: r.findings, summary: summarize(r.findings) }, getVersion()), null, 2) + '\n');
  }
  if (json) {
    const rep = r.report ?? ({ target: path.resolve(target), version: '', stack: { stack: 'unknown' }, score: 100, summary: summarize([]), findings: [], graph: { modules: [], routes: [] } } as unknown as ScanReport);
    const view: ScanReport = { ...rep, findings: r.findings, summary: summarize(r.findings) };
    const body = toCiJson(view, failOn);
    body.diff = { base: r.base, changed: r.changed, scanned: r.scanned, comparedToBase: r.comparedToBase, notes: r.notes };
    await flush(renderJson(body));
  } else {
    await flush(render(r));
  }
  return shouldFail(summarize(r.findings), failOn) ? EXIT.GATE : EXIT.OK;
}

/** Attach `--diff/--staged/--hook` to the scan commands and register `hook`. One call from Commands.ts. */
export function registerDiff(program: Command): void {
  for (const name of ['quick', 'analyze']) {
    const cmd = program.commands.find((c) => c.name() === name);
    if (!cmd) continue;
    cmd.option('--diff [base]', 'scan only files changed versus <base> (default HEAD) plus their importers, and report only NEW findings; see docs/DIFF-MODE.md');
    cmd.option('--staged', 'with --diff: use the staged changes (what the next commit will contain)', false);
    cmd.option('--hook', 'pre-commit mode (used by `deployready hook install`): block only on new critical findings in staged files', false);
    cmd.hook('preAction', async (_parent, actionCmd) => {
      const opts = actionCmd.opts();
      if (opts.diff === undefined && !opts.staged && !opts.hook) return;
      const pathArg = String(actionCmd.args[0] ?? '.');
      let code: number;
      try {
        code = await diffCommand(pathArg, { ...opts, staged: opts.staged || opts.hook, diff: opts.diff });
      } catch (err) {
        logger.error((err as Error).message || 'Unexpected error.');
        code = opts.hook ? 0 : EXIT.ERROR;
      }
      process.exit(code);
    });
  }
  registerHook(program);
}
