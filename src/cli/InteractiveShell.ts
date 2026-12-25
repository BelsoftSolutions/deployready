/**
 * Interactive terminal session for DeployReady. Stays open and accepts one
 * command per step (scan, parse, dynamic, ai, issues, fix, ...) until the user
 * exits. Holds the scan state in memory and updates the score live as issues
 * are fixed or ignored.
 *
 * All "ask before acting" gates live here: live probing, external AI sends, and
 * writing any fix to disk all require an explicit confirmation.
 */
import * as path from 'path';
import * as readline from 'readline';
import chalk from 'chalk';
import ora from 'ora';
import { CodeParser } from '../parser/CodeParser';
import { VulnerabilityDetector } from '../analysis/VulnerabilityDetector';
import { scanGitHistory } from '../secrets/history';
import { supabaseStep } from '../supabase';
import { firebaseStep } from '../firebase';
import { IssueAggregator } from '../analysis/IssueAggregator';
import { LocalhostDetector } from '../dynamic/LocalhostDetector';
import { DynamicTester, skippedScanNote } from '../dynamic/DynamicTester';
import { externalSendDecision } from '../ai/consent';
import { ModelRouter } from '../ai/ModelRouter';
import { sanitizeLine, sanitizeText } from '../utils/sanitize';
import { setupCliProvider } from './cliSetup';
import { verifyAiFindings, droppedNote } from '../ai/verifyAiFindings';
import { ScoreCalculator, isNote, isUnverified } from '../analysis/ScoreCalculator';
import { Verifier, activeContextFromEnv, type VerifyResult } from '../core/Verifier';
import { IssuePresenter } from '../ui/IssuePresenter';
import { ConfigManager } from '../config/ConfigManager';
import { ExportManager } from '../ui/ExportManager';
import { Banner } from '../ui/Banner';
import { DeploymentGuide, platformKeyFromName, platformFromArg, type Platform } from '../ui/DeploymentGuide';
import { PlatformRecommender, type PlatformPick } from '../deploy/PlatformRecommender';
import { ScoreTracker } from '../tracker/ScoreTracker';
import { ChecklistManager } from '../tracker/ChecklistManager';
import { FileEditor } from '../agent/FileEditor';
import { FixManager } from '../agent/FixManager';
import { buildFixPrompt } from '../agent/fixPrompt';
import { openInBrowser } from '../utils/openBrowser';
import { logger } from '../utils/logger';
import { getVersion } from '../utils/version';
import type { AppConfig, CodeGraph, DynamicResults, Finding, ScanReport, Severity } from '../types';
import { hint } from '../utils/selfCommand';

const VERSION = getVersion();

interface SessionState {
  target: string;
  graph: CodeGraph | null;
  staticFindings: Finding[];
  dynamic: DynamicResults | null;
  aiFindings: Finding[];
  aiSummary?: string;
}

/** A spinner that leaves stdin alone: ora's default pauses it on stop, and the next prompt would end the process. */
const spin = (text: string) => ora({ text, discardStdin: false }).start();

export class InteractiveShell {
  private state: SessionState;
  private config!: AppConfig;
  private checklist: ChecklistManager | null = null;
  private ordered: Finding[] = [];
  private running = true;
  private rl: readline.Interface;
  // Buffered async line reader: lines are queued so none are dropped while a
  // command is running, and the same primitive serves nested prompts (confirm).
  private lineBuffer: string[] = [];
  private lineWaiters: ((line: string | null) => void)[] = [];
  private closed = false;
  private muted = false;
  private out: NodeJS.WritableStream;

  constructor(
    target: string,
    io?: { input?: NodeJS.ReadableStream; output?: NodeJS.WritableStream },
  ) {
    this.state = { target: path.resolve(target), graph: null, staticFindings: [], dynamic: null, aiFindings: [] };
    this.out = io?.output ?? process.stdout;
    this.rl = readline.createInterface({
      input: io?.input ?? process.stdin,
      output: this.out,
    });
    // Suppress echo while reading secrets (askHidden sets `muted`).
    const rlAny = this.rl as unknown as { _writeToOutput: (s: string) => void };
    rlAny._writeToOutput = (s: string) => {
      if (!this.muted) this.out.write(s);
    };
    this.rl.on('line', (line) => {
      const waiter = this.lineWaiters.shift();
      if (waiter) waiter(line);
      else this.lineBuffer.push(line);
    });
    // EOF (piped input ends) or Ctrl+C. Don't stop the loop here — let any
    // buffered commands drain first; ask() returns null once they're consumed.
    this.rl.on('close', () => {
      this.closed = true;
      while (this.lineWaiters.length) this.lineWaiters.shift()!(null);
    });
  }

  async start(): Promise<void> {
    this.config = await ConfigManager.load();
    await Banner.play(VERSION);
    await this.intro();
    await this.menu(); // guided first action — no command knowledge required

    while (this.running) {
      const line = await this.ask(chalk.cyan('deployready › '));
      if (line === null) break; // stream closed
      const trimmed = line.trim();
      if (!trimmed) continue;

      const [cmd, ...args] = trimmed.split(/\s+/);
      try {
        await this.dispatch(cmd!.toLowerCase(), args);
      } catch (err) {
        logger.error((err as Error).message || 'Command failed.');
      }
    }
    this.rl.close();
    console.log(chalk.gray('\nBye — stay deploy ready. 👋\n'));
  }

  /** Write a prompt and read the next buffered line. Resolves null when closed. */
  private ask(prompt: string): Promise<string | null> {
    this.out.write(prompt);
    if (this.lineBuffer.length) return Promise.resolve(this.lineBuffer.shift()!);
    if (this.closed) return Promise.resolve(null);
    return new Promise((resolve) => this.lineWaiters.push(resolve));
  }

  /** Read a line without echoing it (for API keys). */
  private async askHidden(prompt: string): Promise<string> {
    this.out.write(prompt);
    this.muted = true;
    const v = await this.ask('');
    this.muted = false;
    this.out.write('\n');
    return v ?? '';
  }

  private async dispatch(cmd: string, args: string[]): Promise<void> {
    switch (cmd) {
      case 'help': case '?': return this.help();
      case 'menu': case 'm': return this.menu();
      case 'scan': return this.scan();
      case 'parse': return this.parse();
      case 'dynamic': case 'live': return this.dynamic();
      case 'ai': case 'analyze': return this.ai();
      case 'issues': case 'list': case 'ls': return this.issues(args[0]);
      case 'show': return this.show(args[0]);
      case 'fix': return this.fix(args[0]);
      case 'prompt': return this.fixPrompt(args[0]);
      case 'verify': case 'v': return this.verify(args[0]);
      case 'done': case 'resolve': return this.mark(args[0], 'fixed');
      case 'ignore': return this.mark(args[0], 'ignored');
      case 'score': return this.printScore();
      case 'status': return this.status();
      case 'deploy': return this.deploy(args[0]);
      case 'export': return this.export(args[0]);
      case 'open': return this.open();
      case 'config': return this.showConfig();
      case 'clear': case 'cls': console.clear(); return;
      case 'exit': case 'quit': case 'q': this.running = false; return;
      default:
        logger.warn(`Unknown command "${cmd}". Type "help" for the list.`);
    }
  }

  // ---------------------------------------------------------------- steps

  private async parse(): Promise<void> {
    const spinner = spin('Parsing codebase + static scan…');
    this.state.graph = await CodeParser.analyze(this.state.target);
    this.state.staticFindings = await VulnerabilityDetector.scan(this.state.target, undefined, this.state.graph.routes);
    // The same static sources as `analyze`: without them the session scored a leaked key in git history as absent.
    spinner.text = 'Scanning git history and database rules…';
    const history = await scanGitHistory(this.state.target);
    const supabase = await supabaseStep(this.state.target, {});
    const firebase = await firebaseStep(this.state.target, {});
    this.state.staticFindings.push(...history.findings, ...supabase.staticFindings, ...firebase.staticFindings);
    this.recompute();
    spinner.succeed(
      `Parsed ${this.state.graph.fileCount} files, ${this.state.graph.routes.length} routes — ${this.state.staticFindings.length} static findings.`,
    );
    if (this.state.graph.gitignoreSkipped) {
      logger.info(`Skipped ${this.state.graph.gitignoreSkipped} path(s) listed in .gitignore.`);
    }
    if (this.state.graph.specFiles?.length) {
      logger.info(`Read routes from OpenAPI/Swagger file(s) on disk: ${this.state.graph.specFiles.join(', ')}.`);
    }
    for (const note of this.state.graph.discoveryNotes ?? []) logger.info(note);
    this.printScore();
  }

  private async dynamic(): Promise<void> {
    const routes = this.state.graph?.routes ?? [];
    if (this.state.graph && routes.length === 0) {
      logger.info('No routes discovered; dynamic checks skipped.');
      this.state.dynamic = { baseUrl: '', reachable: false, endpoints: [], probed: [], skipped: [], findings: [skippedScanNote('dynamic-skipped', 0, [])] };
      this.recompute();
      return;
    }
    const detect = spin('Looking for a local server on localhost…');
    const app = await LocalhostDetector.find(this.config.defaultPorts);
    if (!app) {
      detect.info('No local server found listening on common ports. Start your app, then run `dynamic` again.');
      return;
    }
    detect.succeed(`Found a local server listening on port ${app.port} (${app.baseUrl}).`);

    if (!(await this.confirm(`Run live security/performance tests against ${app.baseUrl}? (GET only)`, true))) {
      logger.info('Skipped live tests.');
      return;
    }
    const aggressive = await this.confirm('Also run aggressive tests (small burst to probe rate limiting)?', false);

    const spinner = spin('Running live tests…');
    this.state.dynamic = await DynamicTester.run(app.baseUrl, routes, { aggressive });
    this.recompute();
    spinner.succeed(`Live tests done — ${this.state.dynamic.findings.length} runtime findings.`);
    this.printScore();
  }

  private async ai(): Promise<void> {
    if (!this.hasFindings()) return logger.warn('Nothing to analyze yet. Run `parse` or `scan` first.');

    const router = new ModelRouter(this.config);
    if (!router.isConfigured()) {
      return logger.warn(hint('No AI model configured. Run `deployready init` (or set an API key, or install and log in to the claude/codex CLI) first.'));
    }
    const ready = await router.checkReady();
    if (ready.state !== 'ready') return logger.warn(`AI provider not ready: ${ready.message}`);
    // Interactive session: ask before every external send unless the user pre-approved it with
    // config `allowExternalAi: true` (warnBeforeExternalSend: false no longer skips this).
    const decision = externalSendDecision(router.sendsExternally, this.config, { interactive: true });
    if (decision === 'approved') logger.info(`${router.consentNotice('report')} (pre-approved by allowExternalAi)`);
    if (decision === 'ask') {
      logger.warn(router.consentNotice('report'));
      if (!(await this.confirm('Continue with AI analysis?', true))) return logger.info('Skipped AI analysis.');
    }

    const spinner = spin(`Analyzing with ${this.config.model}…`);
    try {
      const analysis = await router.analyze(this.buildReport());
      const verified = await verifyAiFindings(analysis.findings, this.state.target);
      this.state.aiFindings = verified.findings;
      this.state.aiSummary = analysis.summary || undefined;
      this.recompute();
      spinner.succeed('AI analysis complete.');
      if (verified.dropped > 0) logger.warn(droppedNote(verified.dropped));
      if (this.state.aiSummary) console.log('\n' + chalk.cyan('🤖 ') + this.state.aiSummary + '\n');
      this.printScore();
    } catch (err) {
      spinner.fail(`AI analysis failed: ${(err as Error).message}`);
    }
  }

  private async scan(): Promise<void> {
    await this.parse();
    await this.dynamic();
    if (new ModelRouter(this.config).isConfigured() && (await this.confirm('Run AI analysis on the findings?', false))) {
      await this.ai();
    }
    this.issues();
  }

  // ---------------------------------------------------------------- views

  private issues(filter?: string): void {
    if (!this.hasFindings()) return logger.warn('No findings yet. Run `scan` or `parse`.');
    const sev = this.parseSeverity(filter);
    let shown = 0;
    this.ordered.forEach((f, i) => {
      if (sev && (f.severity !== sev || isNote(f))) return;
      console.log(`  ${chalk.gray(String(i + 1).padStart(2))}. ${this.statusMark(f)} ${this.findingBadge(f)} ${f.title}${this.locText(f)}`);
      shown++;
    });
    if (!shown) logger.info('No findings match that filter.');
    else console.log('');
    this.printScore();
  }

  private show(arg?: string): void {
    const f = this.findingAt(arg);
    if (!f) return;
    const refs = [f.owasp, f.cwe].filter(Boolean).join('  ');
    console.log('\n' + chalk.bold(f.title));
    console.log(`  ${this.findingBadge(f)}  ${chalk.gray(`[${f.source}]`)}  ${chalk.gray(refs)}`);
    if (f.file || f.endpoint) console.log(`  ${chalk.gray('where:')} ${f.endpoint ?? `${f.file}:${f.line ?? '?'}`}`);
    if (f.evidence) console.log(`  ${chalk.gray('evidence:')} ${f.evidence}`);
    if (f.proof) for (const line of IssuePresenter.proofLines(f.proof)) console.log(`  ${chalk.gray(line)}`);
    console.log(`  ${chalk.gray('what:')} ${f.description}`);
    console.log(`  ${chalk.gray('fix:')} ${f.recommendation}\n`);
  }

  /** `prompt <n>` — print a paste-ready instruction for a coding agent to fix finding n. */
  private fixPrompt(arg?: string): void {
    const f = this.findingAt(arg);
    if (!f) return;
    console.log('\n' + chalk.gray('  Paste this into your coding agent:') + '\n');
    console.log(sanitizeText(buildFixPrompt(f)).replace(/^/gm, '  ') + '\n');
  }

  private status(): void {
    console.log('');
    console.log(`  target:  ${this.state.target}`);
    console.log(`  parsed:  ${this.state.graph ? `yes (${this.state.graph.stack.stack})` : chalk.gray('no')}`);
    console.log(`  dynamic: ${this.state.dynamic ? `yes (${this.state.dynamic.baseUrl || 'skipped: no routes'})` : chalk.gray('no')}`);
    console.log(`  ai:      ${this.state.aiFindings.length ? 'yes' : chalk.gray('no')}`);
    console.log(`  model:   ${this.config.model}`);
    console.log('');
    this.printScore();
  }

  // ---------------------------------------------------------------- fix flow

  private async fix(arg?: string): Promise<void> {
    if (arg === '--all' || arg === 'all') return this.fixAll();
    const f = this.findingAt(arg);
    if (!f) return;
    this.show(arg);

    const editor = new FileEditor(this.state.target);

    // 1. Safe deterministic auto-fix. Line-based fixers are optimistic, so if
    //    the exact occurrence can't be safely rewritten we fall through to AI.
    if (FixManager.autoFixable(f)) {
      if (await this.confirm('Apply the automatic fix for this issue?', true)) {
        try {
          const res = await FixManager.autoFix(f, editor);
          logger.success(res.message);
          if (res.backup) logger.info(`Backup: ${res.backup}`);
          await this.verifyAndMark(f, true);
          return;
        } catch (err) {
          logger.info(`Automatic fix didn't apply (${(err as Error).message}). Trying an AI-proposed fix…`);
          // fall through to the AI path below
        }
      } else {
        return;
      }
    }

    // 2. AI-proposed fix (needs file+line and a configured model).
    const router = new ModelRouter(this.config);
    if (FixManager.aiFixable(f) && router.isConfigured()) {
      if (!(await this.confirm('Ask the AI model to propose a code fix for this snippet?', true))) {
        return this.offerManualMark(f);
      }
      // Source code leaves the machine here: always ask in the shell, even when allowExternalAi is set.
      if (router.sendsExternally) {
        logger.warn(router.consentNotice('snippet'));
        if (!(await this.confirm('Send the snippet and get a proposed fix?', true))) return this.offerManualMark(f);
      }
      await this.aiFixFlow(f, editor, router);
      return;
    }

    // 3. No automated path — show guidance and let the user mark it.
    logger.info('No automated fix available for this issue. Apply the recommendation above manually.');
    await this.offerManualMark(f);
  }

  /**
   * `fix --all` — apply every safe, deterministic fix at once (one confirmation, a backup per
   * edit), then re-verify each. AI-proposed fixes are never run in bulk: they still need `fix <n>`.
   */
  private async fixAll(): Promise<void> {
    if (!this.hasFindings()) return logger.warn('No findings yet. Run `scan` or `parse`.');
    const open = this.checklist?.openFindings() ?? this.ordered;
    const fixable = open.filter((f) => FixManager.autoFixable(f));
    if (fixable.length === 0) {
      return logger.info('Nothing to fix automatically. Use `fix <n>` for AI-proposed fixes.');
    }

    console.log('\n' + chalk.bold(`  ${fixable.length} safe automatic fix${fixable.length === 1 ? '' : 'es'}:`));
    for (const f of fixable) {
      console.log(`  ${this.findingBadge(f)} ${f.title}  ${chalk.gray(f.endpoint ?? `${f.file}:${f.line ?? '?'}`)}`);
    }
    console.log('');
    if (!(await this.confirm('Apply all of these? (a backup is created for each change)', true))) {
      return logger.info('No changes made.');
    }

    const results = await FixManager.autoFixAll(fixable, new FileEditor(this.state.target));
    let verified = 0;
    for (const r of results) {
      if (!r.applied) {
        console.log(`  ${chalk.yellow('–')} skipped  ${r.finding.title}  ${chalk.gray(sanitizeLine(r.message))}`);
        continue;
      }
      const ctx = { target: this.state.target };
      const v = await Verifier.verify(r.finding, ctx).catch(() => ({ status: 'inconclusive' as const }));
      if (v.status === 'still-present') {
        console.log(`  ${chalk.yellow('!')} applied but still detected  ${r.finding.title}`);
        continue;
      }
      this.markFinding(r.finding, 'fixed');
      verified++;
      console.log(`  ${chalk.green('✓')} fixed  ${r.finding.title}  ${chalk.gray(r.finding.file ?? '')}`);
    }
    const skipped = results.filter((r) => !r.applied).length;
    logger.success(`Fixed ${verified} of ${fixable.length}${skipped ? ` (${skipped} skipped: use \`fix <n>\` for an AI diff)` : ''}.`);
    this.printScore();
  }

  private async aiFixFlow(f: Finding, editor: FileEditor, router: ModelRouter): Promise<void> {
    const ready = await router.checkReady();
    if (ready.state !== 'ready') {
      logger.warn(`AI provider not ready: ${ready.message}`);
      return this.offerManualMark(f);
    }
    const spinner = spin('Asking the model for a fix…');
    let snippet, suggestion;
    try {
      snippet = await FixManager.snippetFor(f, editor);
      suggestion = await FixManager.aiSuggest(f, snippet, router);
      spinner.succeed('Proposed fix:');
    } catch (err) {
      spinner.fail(`Could not get a fix: ${(err as Error).message}`);
      return this.offerManualMark(f);
    }

    this.printDiff(f.file!, snippet.startLine, snippet.endLine, snippet.text, suggestion.newCode);
    if (suggestion.explanation) console.log(chalk.gray(`  why: ${sanitizeLine(suggestion.explanation)}\n`));

    if (await this.confirm('Apply this fix to the file? (a backup is created first)', false)) {
      const res = await FixManager.applySuggestion(f, snippet, suggestion.newCode, editor);
      if (!res.applied) {
        logger.warn(res.message);
        return this.offerManualMark(f);
      }
      logger.success(`${res.message} Backup saved to ${res.backup}`);
      await this.verifyAndMark(f, true);
    } else {
      logger.info('Fix not applied.');
    }
  }

  /**
   * Re-run the check for a finding. `appliedChange` = we just edited something,
   * so an "inconclusive" static result is treated as fixed-but-unverified; a
   * standalone `verify`, or an inconclusive live (dynamic/active) result, leaves
   * the finding open: a live fix needs proof.
   */
  private async verifyAndMark(f: Finding, appliedChange: boolean): Promise<void> {
    const spinner = spin('Verifying the fix…');
    const ctx = {
      target: this.state.target,
      dynamic: this.state.dynamic
        ? { baseUrl: this.state.dynamic.baseUrl, routes: this.state.graph?.routes ?? [] }
        : undefined,
      // Tokens come from DEPLOYREADY_TOKEN / DEPLOYREADY_TOKEN_B only; never echoed.
      active: activeContextFromEnv(this.state.dynamic?.baseUrl, this.state.graph?.routes ?? []),
    };
    const res: VerifyResult = await Verifier.verify(f, ctx).catch((err) => ({ status: 'inconclusive' as const, detail: (err as Error).message }));

    if (res.status === 'fixed') {
      spinner.succeed(`Verified — the issue is gone. ✓${res.detail ? ` ${res.detail}` : ''}`);
      this.markFinding(f, 'fixed');
    } else if (res.status === 'still-present') {
      spinner.warn(`Not fixed yet — ${(res.detail ?? 'the check still fails').replace(/\.$/, '')}. Leaving it open.`);
      if (res.proof) for (const line of IssuePresenter.proofLines(res.proof)) console.log(`  ${chalk.gray(line)}`);
      if (appliedChange && f.source === 'dynamic') {
        logger.info('Tip: restart your running app so it picks up the code change, then `verify` again.');
      }
    } else {
      spinner.info(`Inconclusive — ${(res.detail ?? 'no check available').replace(/\.$/, '')}.`);
      if (appliedChange && f.source !== 'dynamic') {
        this.markFinding(f, 'fixed');
        logger.info('Marked fixed (change applied, but not automatically verified).');
      } else if (appliedChange) {
        logger.info('Left open: a live finding is only marked fixed with proof. Restart your app, then `verify` again.');
      }
    }
    this.printScore();
  }

  /** `verify <n>` — re-check a finding on demand without changing files. */
  private async verify(arg?: string): Promise<void> {
    const f = this.findingAt(arg);
    if (!f) return;
    await this.verifyAndMark(f, false);
  }

  private async offerManualMark(f: Finding): Promise<void> {
    const ans = (await this.ask('Mark as [o]pen / [f]ixed / [i]gnored (default open): ')) ?? '';
    const a = ans.trim().toLowerCase();
    if (a === 'f' || a === 'fixed') {
      this.markFinding(f, 'fixed');
      this.printScore();
    } else if (a === 'i' || a === 'ignored') {
      this.markFinding(f, 'ignored');
      this.printScore();
    }
  }

  private printDiff(file: string, start: number, end: number, oldText: string, newText: string): void {
    console.log(chalk.gray(`  ── ${file}:${start}-${end} ──`));
    // Split on CRLF too and drop stray CRs: a leftover "\r" rewinds the cursor and
    // overwrites the "- " marker, so blank lines vanish. Blank and trailing lines are kept.
    const lines = (t: string): string[] => sanitizeText(t).replace(/\r/g, '').split('\n');
    for (const l of lines(oldText)) console.log(chalk.red(`  - ${l}`));
    for (const l of lines(newText)) console.log(chalk.green(`  + ${l}`));
    console.log('');
  }

  // ---------------------------------------------------------------- marking

  private mark(arg: string | undefined, status: 'fixed' | 'ignored'): void {
    const f = this.findingAt(arg);
    if (!f) return;
    this.markFinding(f, status);
    logger.success(`Marked "${f.title}" as ${status}.`);
    this.printScore();
  }

  private markFinding(f: Finding, status: 'fixed' | 'ignored'): void {
    this.checklist?.setStatus(f.id, status);
  }

  // ---------------------------------------------------------------- deploy/export/config

  private deploy(arg?: string): void {
    if (!this.state.graph) return logger.warn('Run `parse` or `scan` first so I know your stack.');
    const stack = this.state.graph.stack.stack;

    // No platform given → recommend one based on the scanned project, then guide.
    if (!arg) {
      const rec = PlatformRecommender.recommend({ stack: this.state.graph.stack, graph: this.state.graph });
      const kindLabel = rec.kind === 'unknown' ? 'app' : `${rec.kind} app`;
      console.log('\n' + chalk.bold(`🚀 Recommended deployment — ${stack} (${rec.size} ${kindLabel})`));
      console.log(`  ${chalk.green('▶')} ${fmtPick(rec.primary)}`);
      if (rec.alternatives.length) {
        console.log(chalk.gray('  alternatives:'));
        rec.alternatives.forEach((a) => console.log('    • ' + fmtPick(a)));
      }
      if (rec.split.recommended) {
        console.log('\n' + chalk.yellow('  ✂ Consider splitting frontend & backend:'));
        console.log(chalk.gray(`    ${rec.split.reason}`));
        if (rec.split.frontend) console.log('    frontend → ' + fmtPick(rec.split.frontend));
        if (rec.split.backend) console.log('    backend  → ' + fmtPick(rec.split.backend));
      }
      rec.notes.forEach((n) => console.log(chalk.gray(`  note: ${n}`)));
      const key = platformKeyFromName(rec.primary.name);
      console.log(chalk.gray(`\n  Tip: \`deploy ${key}\` for step-by-step, or pick any platform (${PLATFORM_LIST}).`));
      this.printGuide(stack, key);
      return;
    }

    const platform = platformFromArg(arg);
    if (!platform) {
      return logger.warn(`Unknown platform "${arg}". Try: ${PLATFORM_LIST} (do) — or run \`deploy\` with no argument for a recommendation.`);
    }
    this.printGuide(stack, platform);
  }

  private printGuide(stack: import('../types').Stack, platform: Platform): void {
    const steps = DeploymentGuide.generate(stack, platform);
    console.log('\n' + chalk.bold(`📦 Deployment guide — ${platform.toUpperCase()} (stack: ${stack})`));
    steps.forEach((s, i) => {
      console.log(`  ${i + 1}. ${s.title}`);
      if (s.command) console.log(chalk.gray(`     $ ${s.command}`));
    });
    console.log('');
  }

  /** `export [md|html|all]` — defaults to a full report (both formats). */
  private async export(fmt?: string): Promise<void> {
    if (!this.hasFindings()) return logger.warn('Nothing to export yet. Run `scan` first.');
    const report = this.buildReport();
    const f = (fmt ?? 'all').toLowerCase();
    if (f === 'md' || f === 'markdown' || f === 'all') {
      logger.success(`Markdown report saved to ${await ExportManager.saveMarkdown(report, this.state.target)}`);
    }
    if (f === 'html' || f === 'dashboard' || f === 'all') {
      logger.success(`HTML dashboard saved to ${await ExportManager.saveHtml(report, this.state.target)}`);
    }
  }

  /** `open` — write the HTML dashboard and launch it in the browser. */
  private async open(): Promise<void> {
    if (!this.hasFindings()) return logger.warn('Nothing to open yet. Run `scan` first.');
    const file = await ExportManager.saveHtml(this.buildReport(), this.state.target);
    logger.success(`HTML dashboard saved to ${file}`);
    openInBrowser(file);
    logger.info('Opening the dashboard in your browser…');
  }

  private showConfig(): void {
    const c = this.config;
    console.log(
      JSON.stringify(
        {
          model: c.model,
          claudeApiKey: c.claudeApiKey ? '«set»' : null,
          openaiApiKey: c.openaiApiKey ? '«set»' : null,
          ollamaPort: c.ollamaPort,
          ollamaModel: c.ollamaModel,
          warnBeforeExternalSend: c.warnBeforeExternalSend,
          defaultPorts: c.defaultPorts,
          probeCommonPaths: c.probeCommonPaths,
        },
        null,
        2,
      ),
    );
  }

  // ---------------------------------------------------------------- helpers

  private recompute(): void {
    const prev = this.checklist?.toState();
    const agg = IssueAggregator.process(this.state.staticFindings, this.state.dynamic?.findings ?? [], this.state.aiFindings);
    this.ordered = agg.findings;
    this.checklist = new ChecklistManager(agg.findings);
    if (prev) this.checklist.applyState(prev);
  }

  private buildReport(): ScanReport {
    const open = this.checklist?.openFindings() ?? this.ordered;
    const agg = IssueAggregator.process(open);
    const graph: CodeGraph =
      this.state.graph ??
      { root: this.state.target, stack: { stack: 'unknown', language: 'unknown', evidence: [] }, entryPoints: [], modules: [], routes: [], fileCount: 0 };
    const now = new Date().toISOString();
    return {
      target: this.state.target,
      startedAt: now,
      finishedAt: now,
      version: VERSION,
      stack: graph.stack,
      graph,
      dynamic: this.state.dynamic ?? undefined,
      findings: this.ordered,
      score: agg.score,
      summary: agg.summary,
      aiSummary: this.state.aiSummary,
    };
  }

  private currentScore(): number {
    return ScoreTracker.current(this.checklist?.openFindings() ?? this.ordered);
  }

  private printScore(): void {
    if (!this.hasFindings()) return;
    const open = this.checklist?.openFindings() ?? this.ordered;
    const { critical: crit, warning: warn, info, unverified, notes } = ScoreCalculator.summarize(open);
    const score = this.currentScore();
    const colored = score >= 80 ? chalk.green : score >= 50 ? chalk.yellow : chalk.red;
    console.log(
      `  ${chalk.bold('Score')} ${colored.bold(`${score}/100`)}  ${chalk.gray('· open:')} ${chalk.red(crit + ' crit')} ${chalk.yellow(warn + ' warn')} ${chalk.blue(info + ' info')}`,
    );
    if (unverified > 0) console.log(chalk.gray(`  ${unverified} AI suggestion(s) (unverified, not scored)`));
    if (notes > 0) console.log(chalk.gray(`  ${notes} note(s) (not scored)`));
  }

  private hasFindings(): boolean {
    return this.ordered.length > 0;
  }

  private findingAt(arg?: string): Finding | null {
    const n = Number(arg);
    if (!arg || !Number.isInteger(n) || n < 1 || n > this.ordered.length) {
      logger.warn(`Give a finding number from the list (1–${this.ordered.length || 0}). Try "issues".`);
      return null;
    }
    return this.ordered[n - 1]!;
  }

  private parseSeverity(s?: string): Severity | null {
    if (s === 'critical' || s === 'crit') return 'critical';
    if (s === 'warning' || s === 'warn') return 'warning';
    if (s === 'info') return 'info';
    return null;
  }

  private statusMark(f: Finding): string {
    const st = this.checklist?.list().find((i) => i.finding.id === f.id)?.status ?? 'open';
    if (st === 'fixed') return chalk.green('✓');
    if (st === 'ignored') return chalk.gray('−');
    return chalk.red('✗');
  }

  private findingBadge(f: Finding): string {
    return isUnverified(f) ? chalk.magenta.bold('UNVERIFIED') : isNote(f) ? chalk.gray.bold('NOTE') : this.sevBadge(f.severity);
  }

  private sevBadge(s: Severity): string {
    if (s === 'critical') return chalk.red.bold('CRIT');
    if (s === 'warning') return chalk.yellow.bold('WARN');
    return chalk.blue.bold('INFO');
  }

  private locText(f: Finding): string {
    const loc = f.endpoint ?? (f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : '');
    return loc ? chalk.gray(`  — ${loc}`) : '';
  }

  private async confirm(message: string, def: boolean): Promise<boolean> {
    const ans = await this.ask(`${message} ${def ? '(Y/n)' : '(y/N)'} `);
    if (ans === null) return def;
    const a = ans.trim().toLowerCase();
    if (a === '') return def;
    return a === 'y' || a === 'yes';
  }

  private help(): void {
    const rows: [string, string][] = [
      ['menu', 'open the guided menu (great if you are not sure what to do)'],
      ['scan', 'run the full pipeline (parse → live tests → optional AI)'],
      ['parse', 'static parse + vulnerability scan'],
      ['dynamic', 'live tests against your running localhost app'],
      ['ai', 'send the findings report to your AI model for deeper analysis'],
      ['issues [crit|warn|info]', 'list findings (optionally filter by severity)'],
      ['show <n>', 'full detail of finding n'],
      ['fix <n>', 'interactive fix: auto-fix, AI-proposed diff, or guidance (auto-verifies)'],
      ['fix --all', 'apply every safe automatic fix in one go (backups made, each one re-verified)'],
      ['prompt <n>', 'print a short, paste-ready fix instruction for your coding agent (no code included)'],
      ['verify <n>', 're-run the check for a finding to confirm it is resolved'],
      ['done <n> / ignore <n>', 'mark finding fixed / ignored (score updates live)'],
      ['score / status', 'show the current score / session state'],
      ['deploy [platform]', 'recommend a host for this project (no arg) or guide a chosen one (aws|do|vercel|render|railway|fly|netlify)'],
      ['export [md|html|all]', 'save the report — markdown, HTML dashboard, or both'],
      ['open', 'save the HTML dashboard and open it in your browser'],
      ['config / clear / help', 'show config / clear screen / this help'],
      ['exit', 'leave the session'],
    ];
    console.log('\n' + chalk.bold('  Commands'));
    for (const [c, d] of rows) console.log(`  ${chalk.cyan(c.padEnd(24))} ${chalk.gray(d)}`);
    console.log('');
  }

  // ---------------------------------------------------------------- guided onboarding

  /** Friendly, plain-language intro shown after the banner. */
  private async intro(): Promise<void> {
    console.log(`  ${chalk.bold('Welcome!')} I check your app for security, performance, and architecture issues`);
    console.log('  before you ship it — then help you fix them, one at a time.');
    console.log('');
    console.log(`  ${chalk.gray('Project:')} ${this.state.target}`);
    const configured = await ConfigManager.exists();
    if (!configured && !process.env.ANTHROPIC_API_KEY && !process.env.OPENAI_API_KEY) {
      console.log(`  ${chalk.gray('AI:')} not set up yet ${chalk.gray('— that\'s fine, the scan works fully offline without it.')}`);
    } else {
      console.log(`  ${chalk.gray('AI:')} ${this.config.model} ${chalk.gray('(used only with your permission, for deeper analysis)')}`);
    }
    console.log('');
  }

  /** Numbered, guided menu so a new user never needs to know command names. */
  private async menu(): Promise<void> {
    console.log(chalk.bold('  What would you like to do?'));
    console.log(`   ${chalk.cyan('1')}  Scan this project now            ${chalk.gray('(recommended)')}`);
    console.log(`   ${chalk.cyan('2')}  Set up or change the AI model`);
    console.log(`   ${chalk.cyan('3')}  How does DeployReady work?`);
    console.log(`   ${chalk.cyan('4')}  Go to the command prompt`);
    console.log(`   ${chalk.cyan('5')}  Exit`);
    console.log('');
    const ans = await this.ask(chalk.cyan('  Pick 1–5 (or type a command) › '));
    if (ans === null) {
      this.running = false;
      return;
    }
    const choice = ans.trim().toLowerCase();
    switch (choice) {
      case '1': case 'scan': return this.guidedScan();
      case '2': case 'setup': return this.setupModel();
      case '3': case 'how': case 'explain': this.explain(); return this.menu();
      case '4': case 'prompt': case '': this.hints(); return;
      case '5': case 'exit': case 'quit': case 'q': this.running = false; return;
      default:
        // Power users can type any real command straight from the menu.
        { const [cmd, ...args] = choice.split(/\s+/); return this.dispatch(cmd!, args); }
    }
  }

  /** Run a scan with a short explanation of each phase, then suggest next steps. */
  private async guidedScan(): Promise<void> {
    console.log(chalk.gray('\n  I will: (1) read your code, (2) test your running app if I find one, (3) score it.\n'));
    await this.scan();
    this.hints();
  }

  /** Context-aware next-step suggestions so the user always knows what to type. */
  private hints(): void {
    console.log('');
    if (this.hasFindings()) {
      console.log(chalk.gray('  Next: ') + chalk.cyan('fix 1') + chalk.gray(' to fix the top issue · ') + chalk.cyan('show 1') + chalk.gray(' for details · ') + chalk.cyan('issues') + chalk.gray(' to list all'));
      console.log(chalk.gray('        ') + chalk.cyan('menu') + chalk.gray(' for options · ') + chalk.cyan('open') + chalk.gray(' for the HTML dashboard · ') + chalk.cyan('exit') + chalk.gray(' to quit'));
    } else {
      console.log(chalk.gray('  Next: ') + chalk.cyan('scan') + chalk.gray(' to analyze this project · ') + chalk.cyan('menu') + chalk.gray(' for options · ') + chalk.cyan('help') + chalk.gray(' for all commands'));
    }
    console.log('');
  }

  /** Short, friendly explainer of the flow + privacy model. */
  private explain(): void {
    console.log('');
    console.log(chalk.bold('  How it works'));
    console.log(`  ${chalk.cyan('1.')} I parse your code and run security/performance checks locally.`);
    console.log(`  ${chalk.cyan('2.')} If your app is running on localhost, I safely probe it (GET requests only, with your OK).`);
    console.log(`  ${chalk.cyan('3.')} You get a 0–100 readiness score and a ranked list of issues (OWASP / CWE tagged).`);
    console.log(`  ${chalk.cyan('4.')} ${chalk.cyan('fix <n>')} walks you through fixing each one — auto-fix, an AI-proposed diff you approve, or guidance.`);
    console.log('');
    console.log(chalk.bold('  Your privacy'));
    console.log('  The scan is local. Nothing is sent to an AI unless you choose to, and even then only a');
    console.log('  redacted findings summary — never your raw code (the one exception is a single snippet');
    console.log('  during ' + chalk.cyan('fix') + ', shown and confirmed first). Use Ollama to stay 100% offline.');
    console.log('');
  }

  /** In-session AI model setup (no need to leave for `init`). */
  private async setupModel(): Promise<void> {
    console.log('');
    console.log(chalk.bold('  Choose an AI model') + chalk.gray('  (optional — scan works without one)'));
    console.log(`   ${chalk.cyan('1')}  Claude (Anthropic)`);
    console.log(`   ${chalk.cyan('2')}  OpenAI`);
    console.log(`   ${chalk.cyan('3')}  Ollama (local, fully offline)`);
    console.log(`   ${chalk.cyan('4')}  Claude CLI (log in with your own Claude plan)`);
    console.log(`   ${chalk.cyan('5')}  Codex CLI (log in with your own ChatGPT/OpenAI plan)`);
    console.log(`   ${chalk.cyan('6')}  Skip for now`);
    const pick = (await this.ask(chalk.cyan('  Pick 1–6 › ')))?.trim();

    if (pick === '1' || pick === '2') {
      const isClaude = pick === '1';
      this.config.model = isClaude ? 'claude' : 'openai';
      const envName = isClaude ? 'ANTHROPIC_API_KEY' : 'OPENAI_API_KEY';
      if (process.env[envName]) {
        logger.success(`Using ${this.config.model} via ${envName} from your environment (key not stored on disk).`);
      } else {
        const key = await this.askHidden(`  Paste your ${isClaude ? 'Anthropic' : 'OpenAI'} API key (hidden), or press Enter to skip: `);
        if (key.trim().length > 10) {
          if (isClaude) this.config.claudeApiKey = key.trim();
          else this.config.openaiApiKey = key.trim();
          logger.success('Key saved (config file is owner-only, 0600).');
        } else {
          logger.info(`No key entered. You can set ${envName} as an environment variable instead.`);
        }
      }
      await ConfigManager.save(this.config);
    } else if (pick === '3') {
      this.config.model = 'ollama';
      await ConfigManager.save(this.config);
      logger.success(`Set to Ollama (local). Make sure it's running: \`ollama serve\` on port ${this.config.ollamaPort}.`);
    } else if (pick === '4' || pick === '5') {
      const provider = pick === '4' ? 'claude-cli' : 'codex-cli';
      this.config.model = provider;
      await ConfigManager.save(this.config);
      await setupCliProvider(provider, {
        confirm: (message, def) => this.confirm(message, def),
        ctx: { cliCommand: this.config.cliCommand ?? null, codexEnabled: this.config.codexEnabled !== false },
      });
    } else {
      logger.info('Skipped AI setup.');
    }
    console.log('');
    return this.menu();
  }
}

/** User-facing list of selectable platforms (kept in sync via DeploymentGuide). */
const PLATFORM_LIST = 'aws, digitalocean, vercel, netlify, cloudflare, render, railway, fly';

/** Format a platform pick for the terminal, marking free tiers as "(free)". */
function fmtPick(p: PlatformPick): string {
  const tag = p.free ? chalk.green(' (free)') : '';
  return `${chalk.bold(p.name)}${tag} ${chalk.gray('— ' + p.reason)} ${chalk.gray(p.url)}`;
}
