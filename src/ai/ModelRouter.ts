/**
 * Single entry point for all AI analysis. Picks the right handler from config,
 * builds + chunks the prompt, and returns structured findings.
 *
 * CRITICAL: every other module talks to AI through here — never import the
 * individual handlers directly.
 *
 * Interface contract:
 *   const router = new ModelRouter(config);
 *   const analysis = await router.analyze(report);
 */
import { ClaudeHandler } from './ClaudeHandler';
import { OpenAIHandler } from './OpenAIHandler';
import { OllamaHandler } from './OllamaHandler';
import { CliHandler } from './CliHandler';
import { CLI_PROVIDERS, isCliModel } from './cli/providers';
import { checkCliReady, cliInstalled } from './cli/ready';
import type { CliContext, CliReadiness } from './cli/ready';
import { PromptBuilder } from './PromptBuilder';
import { ContextChunker } from './ContextChunker';
import { ConfigManager } from '../config/ConfigManager';
import { applyAiOverrides, hostLabel, isLoopbackHost, ollamaOrigin, resolveOpenAiKey, reviewSnippetsEnabled } from './aiSettings';
import { collectSnippets } from './snippets';
import { logger } from '../utils/logger';
import { redact } from '../utils/redact';
import { extractFix, type FixSuggestion } from './parseFix';
import { externalSendDecision, type ExternalSendDecision } from './consent';
import type { AiAnalysis, AppConfig, Finding, ScanReport } from '../types';
import { hint } from '../utils/selfCommand';

interface Handler {
  analyze(prompt: { system: string; user: string }): Promise<AiAnalysis>;
  complete(prompt: { system: string; user: string }): Promise<string>;
}

export type { FixSuggestion } from './parseFix';

export { EXTERNAL_AI_BLOCKED } from './consent';
export type { ExternalSendDecision } from './consent';

export class ModelRouter {
  private readonly config: AppConfig;
  private noticeShown = false;

  constructor(
    config: AppConfig,
    /** Test/advanced hook for the CLI providers (environment, temp root). */
    private readonly cliContext: CliContext = {},
    private readonly env: NodeJS.ProcessEnv = process.env,
  ) {
    this.config = applyAiOverrides(config, env);
  }

  /** Where an API/Ollama call goes, or undefined for the CLI providers. */
  private get endpoint(): string | undefined {
    try {
      if (this.config.model === 'ollama') return ollamaOrigin(this.config.ollamaHost, this.config.ollamaPort);
      if (this.config.model === 'openai') return this.config.aiBaseUrl || 'https://api.openai.com';
    } catch {
      /* an invalid host is reported when the handler is built */
    }
    return undefined;
  }

  /** Opt-in (--ai-review-snippets / DEPLOYREADY_AI_REVIEW_SNIPPETS): redacted flagged lines go with the report. Off by default. */
  get reviewSnippets(): boolean {
    return reviewSnippetsEnabled(this.env);
  }

  private get cliCtx(): CliContext {
    return { ...this.cliContext, cliCommand: this.config.cliCommand ?? null, codexEnabled: this.config.codexEnabled !== false };
  }

  /** True if data will leave the machine for this model (i.e. not Ollama). */
  get sendsExternally(): boolean {
    if (this.config.model === 'ollama') {
      const e = this.endpoint;
      return e ? !isLoopbackHost(e) : false; // a remote Ollama host is a network send
    }
    if (this.config.model === 'openai' && this.config.aiBaseUrl) return !isLoopbackHost(this.config.aiBaseUrl); // a local OpenAI-compatible server stays local
    return true;
  }

  /**
   * One line saying exactly what leaves the machine and where. Default: metadata only (rule ids, titles, file paths,
   * severities; no code). With --ai-review-snippets: also one redacted line per flagged finding.
   */
  sendNotice(report?: Pick<ScanReport, 'target' | 'findings'>): string {
    const where = this.endpoint ? hostLabel(this.endpoint) : this.config.model;
    if (!this.reviewSnippets) return `AI review sends to ${where}: findings metadata only (rule ids, titles, file paths, severities); no source code.`;
    const n = report ? Object.keys(collectSnippets(report)).length : undefined;
    return `AI review sends to ${where}: findings metadata plus ${n === undefined ? 'one' : n} redacted flagged line(s) (--ai-review-snippets; secrets, emails, JWTs and long random strings replaced by placeholders; never whole files).`;
  }

  /**
   * Single consent rule for every external AI send (report or snippet). CLI providers (claude/codex
   * CLIs) count as external: they forward the prompt to a hosted model.
   */
  externalSendDecision(ctx: { interactive: boolean; allowExternalAi?: boolean }): ExternalSendDecision {
    return externalSendDecision(this.sendsExternally, this.config, ctx);
  }

  /** Whether a usable handler can be constructed (key present, etc.). */
  isConfigured(): boolean {
    if (this.config.model === 'ollama') return true;
    if (isCliModel(this.config.model)) return cliInstalled(this.config.model, this.cliCtx);
    if (this.config.model === 'openai' && this.config.aiBaseUrl) return true; // a compatible server may need no key
    return Boolean(this.resolveKey());
  }

  private resolveKey(): string | null {
    return this.config.model === 'openai' ? resolveOpenAiKey(this.config, this.env) : ConfigManager.resolveKey(this.config);
  }

  /**
   * Async readiness. API providers: same as isConfigured(). CLI providers: also asks the CLI's own
   * status command whether it is logged in (no model call, no token read).
   */
  async checkReady(): Promise<CliReadiness | { state: 'ready' | 'missing'; message: string }> {
    if (isCliModel(this.config.model)) return checkCliReady(this.config.model, this.cliCtx);
    const ok = this.isConfigured();
    return { state: ok ? 'ready' : 'missing', message: ok ? 'Configured.' : 'No API key configured.' };
  }

  /** Where data goes, for the consent prompt. CLI providers run under the user's own plan, not API terms. */
  consentNotice(kind: 'report' | 'snippet'): string {
    if (kind === 'report' && !isCliModel(this.config.model)) {
      this.noticeShown = true;
      return this.sendNotice();
    }
    const what =
      kind === 'report'
        ? 'a STRUCTURED findings report (no source code, secrets redacted)'
        : 'the relevant snippet (secrets redacted)';
    if (isCliModel(this.config.model)) {
      const spec = CLI_PROVIDERS[this.config.model];
      return `This will send ${what} through ${spec.route}. It is handled under that plan's data policy (not API terms) and counts against your plan limit.`;
    }
    return kind === 'report'
      ? `This will send ${what} to the ${this.config.model} API.`
      : 'To fix code, the relevant snippet (secrets redacted) is sent to the AI model.';
  }

  /** Exactly what would be sent externally, for the consent prompt. */
  previewPayload(report: ScanReport): string {
    return PromptBuilder.preview(report);
  }

  async analyze(report: ScanReport): Promise<AiAnalysis> {
    const { handler, contextTokens } = this.redactingHandler();
    const fitted = ContextChunker.fit(report, contextTokens);
    const snippets = this.reviewSnippets && !isCliModel(this.config.model) ? collectSnippets(fitted) : undefined;
    if (!this.noticeShown && !isCliModel(this.config.model)) logger.info(this.sendNotice(fitted));
    this.noticeShown = false;
    const prompt = PromptBuilder.build(fitted, snippets);
    return handler.analyze(prompt);
  }

  /**
   * Ask the model to rewrite `snippet` to fix `finding`; `imports` is read-only context. Both are redacted
   * before sending. Caller is responsible for obtaining the user's consent.
   */
  async suggestFix(finding: Finding, snippet: string, imports: string[] = []): Promise<FixSuggestion> {
    const { handler } = this.redactingHandler();
    const prompt = PromptBuilder.buildFixPrompt(finding, redact(snippet), imports.length ? redact(imports.join('\n')) : undefined);
    const raw = await handler.complete(prompt);
    const parsed = extractFix(raw);
    if (!parsed) throw new Error('The model did not return a usable fix.');
    return parsed;
  }

  /**
   * The resolved handler behind a guard that redacts every prompt (system + user) right before it
   * leaves the process, whichever provider (API, CLI stdin, Ollama) is behind it.
   */
  private redactingHandler(): { handler: Handler; contextTokens: number } {
    const { handler, contextTokens } = this.resolveHandler();
    const clean = (p: { system: string; user: string }) => ({ system: redact(p.system), user: redact(p.user) });
    return {
      contextTokens,
      handler: {
        analyze: (p) => handler.analyze(clean(p)),
        complete: (p) => handler.complete(clean(p)),
      },
    };
  }

  private resolveHandler(): { handler: Handler; contextTokens: number } {
    switch (this.config.model) {
      case 'claude': {
        const key = ConfigManager.resolveKey(this.config);
        if (!key) throw new Error(hint('No Claude API key configured. Run `deployready init` or set ANTHROPIC_API_KEY.'));
        return { handler: new ClaudeHandler(key), contextTokens: ClaudeHandler.contextTokens };
      }
      case 'openai': {
        const key = this.resolveKey();
        if (!key && !this.config.aiBaseUrl) throw new Error(hint('No OpenAI API key configured. Run `deployready init` or set OPENAI_API_KEY.'));
        return { handler: new OpenAIHandler(key ?? '', this.config.aiModel || undefined, this.config.aiBaseUrl), contextTokens: OpenAIHandler.contextTokens };
      }
      case 'claude-cli':
      case 'codex-cli':
        return {
          handler: new CliHandler(this.config.model, { ...this.cliCtx, model: this.config.cliModel }),
          contextTokens: CliHandler.contextTokens,
        };
      case 'ollama':
        return {
          handler: new OllamaHandler(this.config.ollamaPort, this.config.ollamaModel, this.config.ollamaHost),
          contextTokens: OllamaHandler.contextTokens,
        };
      default:
        throw new Error(`Unknown model: ${String(this.config.model)}`);
    }
  }
}

