/**
 * CLI command definitions via Commander.js: analyze, init, report.
 * Each action wraps its work in try/catch and exits with a human-readable error.
 */
import * as fs from 'fs';
import * as nodePath from 'path';
import { Command } from 'commander';
import { Orchestrator } from '../core/Orchestrator';
import { InteractiveShell } from './InteractiveShell';
import { Onboarding } from './Onboarding';
import { runMode } from './modes';
import { ConfigManager } from '../config/ConfigManager';
import { ExportManager } from '../ui/ExportManager';
import {
  resolveFailOn,
  gateLine,
  shouldFail,
  toCiJson,
  EXIT,
  serializeBaseline,
  parseBaseline,
  compareToBaseline,
  gatedFindings,
  describeComparison,
  summarize,
  releaseExitCode,
  type BaselineComparison,
} from '../core/CiGate';
import { parseReleasePolicy, parseReleaseStateThreshold, withRelease } from '../core/releaseState';
import { logger, setVerbose, setQuiet } from '../utils/logger';
import { getVersion } from '../utils/version';
import { renderTokenHelp } from '../active/tokenHelp';
import { projectDeclaresIdentities } from '../active/projectConfig';
import { assertLoopback } from '../dynamic/httpClient';
import { runPolicyInit } from '../analysis/policyDraft';
import { CodeParser } from '../parser/CodeParser';
import { FileWalker } from '../utils/FileWalker';
import { runAnalyzeFix } from '../mcp/analyzeFix';
import { startMcpServer } from '../mcp/server';
import { registerAgentInit } from './agentInit';
import { registerVerify } from './verifyCmd';
import { badgeMarkdown, badgeSvg } from '../ui/badge';
import { toSarif } from '../ui/Sarif';
import { renderJson } from '../ui/sanitize';
import { parseOwnedHosts } from '../active/scope';
import { generateSbom } from '../sbom';
import { registerDiff } from './diffMode';
import { registerTelemetry } from './telemetryCmd';
import { registerFeedback } from './feedbackCmd';
import { describeSession, loadSession, magicLinkLogin, recordSession, resolveInstallMode, scriptedLogin, supabaseLogin, verifySessionInBrowser, detectCookieEncoding, COOKIE_ENCODINGS, type CookieEncoding } from '../auth';
import { exportAiFlags } from '../ai/aiSettings';
import { scanRefusal } from './scanGuard';
import { hint } from '../utils/selfCommand';

const VERSION = getVersion();

export function buildProgram(): Command {
  const program = new Command();

  program
    .name('deployready')
    .description('Local-first, AI-optional production-readiness scanner for your app.')
    .version(VERSION)
    .option('-v, --verbose', 'verbose debug output', false)
    .hook('preAction', (thisCmd, actionCmd) => {
      if (thisCmd.opts().verbose) setVerbose(true);
      const parent = actionCmd.parent && actionCmd.parent !== thisCmd ? `${actionCmd.parent.name()} ` : '';
      const target = actionCmd.processedArgs[0] as unknown;
      const refusal = typeof target === 'string' ? scanRefusal(`${parent}${actionCmd.name()}`, target) : undefined;
      if (refusal) throw new Error(refusal);
    });

  // Default: a quick, quiet, safe scan. `--deep` and `--ci` select the other guided modes (src/cli/modes.ts).
  program
    .command('quick', { isDefault: true })
    .description('Quick scan (default when no command is given): static analysis + secrets, offline, with a short summary; --deep for everything, --ci for pipelines')
    .argument('[path]', 'path to the project', '.')
    .option('--all', 'list every finding (the quick summary hides info and lower-confidence warnings)', false)
    .option('--deep', 'the full scan: live checks when a local server is found, dependency audits; asks before anything contacts the network', false)
    .option('--ci', 'pipeline preset: no prompts, no colour, SARIF to deployready.sarif, baseline honoured; exits 2 on a confirmed critical, not-ready or insufficient-evidence (--fail-on none opts out of the severity gate)', false)
    .option('--fail-on <severity>', 'with --ci: exit 2 if findings at/above this severity exist: critical (default) | warning | info | none')
    .option('-y, --yes', 'with --deep: answer the network prompt yes; never approves an external AI provider or write probes', false)
    .option('--offline', 'with --ci: skip engines that contact a network service', false)
    .option('--baseline <file>', 'gate only on findings NOT in this baseline file (--ci also reads .deployready-baseline.json)')
    .option('--sarif <file>', 'write a SARIF 2.1.0 report to this file (--ci default: deployready.sarif)')
    .option('--exclude <glob>', 'skip paths matching this gitignore-style glob (repeatable)', collect, [] as string[])
    .action(async (path: string, opts) => {
      await guard(async () => {
        await runMode(path, {
          all: opts.all, deep: opts.deep, ci: opts.ci, yes: opts.yes, offline: opts.offline,
          baseline: opts.baseline, sarif: opts.sarif, exclude: opts.exclude, failOn: opts.failOn,
        });
      });
    });

  // The interactive shell (the old default).
  program
    .command('interactive')
    .alias('shell')
    .description('Start the interactive session')
    .argument('[path]', 'path to the project', '.')
    .action(async (path: string) => {
      await guard(async () => {
        await new InteractiveShell(path).start();
      });
    });

  // Explicit one-shot scan (non-interactive / CI).
  program
    .command('analyze')
    .description('Run a single non-interactive scan and print results')
    .argument('[path]', 'path to the project', '.')
    .option('-y, --yes', 'auto-approve prompts (non-interactive); never approves sending data to an external AI provider, see --allow-external-ai', false)
    .option('--fix', 'apply safe fixes (untrack and gitignore .env files, with backups), re-scan, and say "Fixed" only for findings the re-scan no longer reports', false)
    .option('--fix-source', 'with --fix: also let the deterministic line fixers rewrite application source (weak hash, TLS off, ...); off by default', false)
    .option('--no-dynamic', 'skip live localhost testing')
    .option('--no-ai', 'skip AI analysis (local results only)')
    .option('--ai-base-url <url>', 'use an OpenAI-compatible endpoint (https://host/v1; http only on loopback) instead of api.openai.com ($DEPLOYREADY_AI_BASE_URL); see docs/AI-PRIVACY.md')
    .option('--ai-api-key-env <name>', 'NAME of the environment variable holding the key for --ai-base-url (never the key itself) ($DEPLOYREADY_AI_API_KEY_ENV)')
    .option('--ai-model <name>', 'model name for the OpenAI-compatible endpoint ($DEPLOYREADY_AI_MODEL)')
    .option('--ollama-host <host>', 'Ollama host: host, host:port or URL, default 127.0.0.1:11434 ($OLLAMA_HOST); a non-loopback host counts as an external send')
    .option('--ai-review-snippets', 'opt in: also send ONE redacted flagged line per finding to the AI model (default: metadata only, no code); see docs/AI-PRIVACY.md', false)
    .option('--allow-external-ai', 'allow sending the redacted report to an external AI provider (API or claude/codex CLI) without a prompt; needed for AI in --yes/--json/CI runs', false)
    .option('--aggressive', 'enable aggressive tests (rate-limit burst)', false)
    .option('--export', 'write deployready-report.md to the project root', false)
    .option('--html', 'write an HTML dashboard (deployready-report.html)', false)
    .option('--open', 'open the HTML dashboard in your browser after the scan (implies --html)', false)
    .option('--json', 'print a machine-readable JSON report to stdout (implies --yes)', false)
    .option('--sarif <file>', 'write a SARIF 2.1.0 report (for GitHub code scanning) to this file')
    .option('--ci', 'pipeline preset: non-interactive, fail on critical (same as --fail-on critical unless you pass --fail-on)', false)
    .option(
      '--fail-on <severity>',
      'exit non-zero (code 2) if findings at/above this severity exist: critical | warning | info | none. Default: critical with --json, --sarif or --ci; none for plain interactive runs (which print a Gate line). --fail-on none opts out',
    )
    .option(
      '--fail-on-release-state <state>',
      'exit 2 if the release state is at/worse than this (ready-with-accepted-risks | review-required | not-ready | insufficient-evidence); exit 3 when it is insufficient-evidence',
    )
    .option(
      '--baseline <file>',
      'gate only on findings NOT in this baseline file (existing issues are grandfathered)',
    )
    .option(
      '--write-baseline <file>',
      'write the current findings to a baseline file and exit 0 (accept current state)',
    )
    .option('--strict-baseline', 'also fail (exit 2) when the baseline has stale suppressions (entries with no matching finding)', false)
    .option(
      '--probe-common-paths',
      'opt in to the common-path probe: also request a fixed, printed list of well-known paths (/.env, /.git/config, ...) on your local app; see docs/COMMON-PATH-PROBE.md',
    )
    .option('--no-probe-common-paths', 'force the common-path probe off for this run, even if the config key enables it')
    .option('--active', 'run active (authenticated) authorization tests — needs --token, or identities + a policy in .deployready.json (docs/AUTHZ.md)', false)
    .option('--token <jwt>', 'bearer JWT for the active scan (your test user); prefer the DEPLOYREADY_TOKEN environment variable, which keeps it out of `ps` and shell history')
    .option('--token-b <jwt>', 'second-identity JWT, for tenant/IDOR isolation tests; prefer the DEPLOYREADY_TOKEN_B environment variable')
    .option('--supabase', 'run live, read-only Supabase checks (only on a local or proven-owned project; see docs/SUPABASE.md)', false)
    .option('--supabase-url <url>', 'Supabase project URL (default: $SUPABASE_URL, then the project files)')
    .option('--supabase-anon-key <key>', 'anon/publishable key (default: $SUPABASE_ANON_KEY, then the project files)')
    .option('--supabase-service-key <key>', 'service_role key proving ownership (prefer $SUPABASE_SERVICE_ROLE_KEY)')
    .option('--supabase-access-token <token>', 'Supabase access token proving ownership (prefer $SUPABASE_ACCESS_TOKEN)')
    .option('--supabase-db-url [url]', 'compare migrations with the live database, read-only (a postgres:// URL you own; without a value: $SUPABASE_DB_URL)')
    .option('--deployed-functions [file]', 'compare supabase/config.toml verify_jwt with the deployed Edge Functions: a recorded export file (CI), or without a value ask the Management API with $SUPABASE_ACCESS_TOKEN (no service-role key; see docs/SUPABASE-JWT-DRIFT.md)')
    .option('--supabase-hosted', 'read-only hosted project advisories via the Management API: leaked-password protection, OTP expiry, password policy, email confirmation, Postgres upgrade, security advisors (token: $SUPABASE_ACCESS_TOKEN; see docs/SUPABASE-HOSTED-CHECKS.md)', false)
    .option('--project-ref <ref>', 'hosted project ref for --supabase-hosted (default: config.toml project_id, the project URL host, or supabase/.temp/project-ref)')
    .option('--supabase-token-env <name>', 'NAME of the environment variable holding the Supabase access token for --supabase-hosted (default SUPABASE_ACCESS_TOKEN)')
    .option('--supabase-cross-user', 'also test whether test user A can read user B\'s rows ($SUPABASE_TEST_USER_A_EMAIL/_PASSWORD, _B_)', false)
    .option('--firebase-emulator', 'prove Firebase security rules with the Firebase Emulator Suite (needs your own firebase-tools + Java; localhost only; see docs/FIREBASE.md)', false)
    .option('--safety-level <level>', 'active-scan safety level: passive | read-only (default) | controlled-active | stateful')
    .option('--dry-run', 'list the active requests (or the authorization-matrix plan) that would be sent, without sending any', false)
    .option('--url <url>', 'base URL of the running app for the live (dynamic) scan, e.g. http://127.0.0.1:3456; loopback only (default: --active-url, else a server found on common local ports)')
    .option('--active-url <url>', 'base URL for the active scan (default: the app found on localhost); non-loopback needs --i-own-this-target')
    .option('--exclude <glob>', 'skip paths matching this gitignore-style glob (repeatable; also "exclude" in .deployready.json); excluded paths are never read', collect, [] as string[])
    .option('--no-deps', 'skip dependency-vulnerability engines (npm/pnpm audit, OSV-Scanner, pip-audit)')
    .option('--no-history', 'skip the git-history secret scan (reads up to 3000 commits, a few seconds on large repos)')
    .option('--engines <list>', 'comma-separated engines to run (npm-audit, osv-scanner, pip-audit, semgrep, trivy, checkov, all); semgrep, trivy and checkov run only when named; see docs/ENGINES.md')
    .option('--offline', 'skip engines that contact a network service (they send package names/versions, never source code)', false)
    .option('--semgrep-config <path-or-registry>', 'rules for the opt-in semgrep engine (never defaulted; metrics are off)')
    .option(
      '--i-own-this-target <host>',
      'confirm you own this non-loopback host so active probes may target it (repeatable; exact host only)',
      (v: string, prev: string[]) => [...prev, v],
      [] as string[],
    )
    .action(async (path: string, opts) => {
      await guard(async () => {
        const { failOn, explicit: failOnExplicit } = resolveFailOn(opts.failOn, {
          json: opts.json, sarif: Boolean(opts.sarif), ci: opts.ci,
        });
        const releaseThreshold = opts.failOnReleaseState ? parseReleaseStateThreshold(opts.failOnReleaseState) : undefined;
        if (opts.json) setQuiet(true); // keep stdout clean for JSON consumers

        // Tokens: the flag wins, then the environment (kept out of `ps` and shell history). Never printed.
        if (opts.token || opts.tokenB) {
          logger.warn('A token was passed on the command line, where `ps` and your shell history can see it. Set DEPLOYREADY_TOKEN (and DEPLOYREADY_TOKEN_B) in the environment instead.');
        }
        const token: string | undefined = opts.token || process.env.DEPLOYREADY_TOKEN?.trim() || undefined;
        const tokenB: string | undefined = opts.tokenB || process.env.DEPLOYREADY_TOKEN_B?.trim() || undefined;

        // Dynamic scan target: --url, else --active-url when it is a loopback address. Loopback only.
        let dynamicUrl: string | undefined;
        if (opts.url) {
          try {
            assertLoopback(opts.url);
          } catch (err) {
            const host = (() => { try { return new URL(opts.url).hostname; } catch { return String(opts.url); } })();
            throw new Error(`--url must be a loopback address (localhost, 127.0.0.1 or [::1]); DeployReady's live scan only probes your own machine, and "${host}" is not one. ${(err as Error).message.startsWith('Invalid') ? (err as Error).message : ''}`.trim());
          }
          dynamicUrl = opts.url;
        } else if (opts.activeUrl) {
          try { assertLoopback(opts.activeUrl); dynamicUrl = opts.activeUrl; } catch { /* a non-loopback active target never becomes the dynamic target */ }
        }

        // Active scan needs a token; if asked for without one, show how to get it.
        let active = Boolean(opts.active);
        if (active && !token && !projectDeclaresIdentities(path)) {
          active = false;
          if (!opts.json) {
            logger.warn('--active needs a token (set DEPLOYREADY_TOKEN, or pass --token). Skipping the active scan for now.\n');
            console.log(renderTokenHelp());
            console.log('');
          }
        }

        exportAiFlags({ aiBaseUrl: opts.aiBaseUrl, aiApiKeyEnv: opts.aiApiKeyEnv, aiModel: opts.aiModel, ollamaHost: opts.ollamaHost, aiReviewSnippets: opts.aiReviewSnippets });
        const analyzeOpts = {
          yes: opts.yes || opts.json || opts.ci, // JSON and CI modes are non-interactive
          noDynamic: !opts.dynamic, // commander sets .dynamic=false for --no-dynamic
          noAi: !opts.ai,
          allowExternalAi: opts.allowExternalAi === true,
          aggressive: opts.aggressive,
          probeCommonPaths: opts.probeCommonPaths as boolean | undefined, // undefined = not on the command line
          export: opts.export,
          html: opts.html,
          open: opts.open,
          json: opts.json,
          active,
          token,
          tokenB,
          url: dynamicUrl,
          exclude: (opts.exclude as string[] | undefined) ?? [],
          noHistory: opts.history === false,
          firebaseEmulator: Boolean(opts.firebaseEmulator),
          engines: { noDeps: !opts.deps, engines: opts.engines as string | undefined, offline: opts.offline as boolean, semgrepConfig: opts.semgrepConfig as string | undefined },
          supabase: {
            live: opts.supabase,
            url: opts.supabaseUrl,
            anonKey: opts.supabaseAnonKey,
            serviceKey: opts.supabaseServiceKey,
            accessToken: opts.supabaseAccessToken,
            crossUser: opts.supabaseCrossUser,
            dbUrl: opts.supabaseDbUrl as string | boolean | undefined,
            deployedFunctions: opts.deployedFunctions as string | boolean | undefined,
            hosted: Boolean(opts.supabaseHosted),
            projectRef: opts.projectRef as string | undefined,
            tokenEnv: opts.supabaseTokenEnv as string | undefined,
            offline: Boolean(opts.offline),
          },
          activeUrl: opts.activeUrl as string | undefined,
          ownedHosts: opts.iOwnThisTarget as string[],
          activeRequested: Boolean(opts.active),
          safetyLevel: opts.safetyLevel as string | undefined,
          dryRun: Boolean(opts.dryRun),
        };
        let report = await Orchestrator.analyze(path, analyzeOpts);
        const fixOutcome = opts.fix ? await runAnalyzeFix(path, report, analyzeOpts, { yes: opts.yes || opts.ci, json: opts.json, fixSource: Boolean(opts.fixSource) }) : undefined;
        if (fixOutcome) report = fixOutcome.report;
        const releaseCtx = {
          policy: report.release?.policy ?? parseReleasePolicy(undefined).policy,
          policyWarnings: report.release?.policyWarnings,
          verification: report.release?.verification
            ? { fixedVerified: report.release.verification.fixedVerified, fixedUnverified: report.release.verification.fixedUnverified }
            : undefined,
        };

        // Accept the current findings as the baseline, then stop (no gating).
        if (opts.writeBaseline) {
          const previous = fs.existsSync(opts.writeBaseline)
            ? parseBaseline(fs.readFileSync(opts.writeBaseline, 'utf8'))
            : undefined;
          const body = serializeBaseline(report.findings, { root: report.target, previous });
          fs.writeFileSync(opts.writeBaseline, body);
          logger.success(`Wrote baseline with ${report.summary.total} finding(s) to ${opts.writeBaseline}.`);
          return;
        }

        if (opts.sarif) {
          fs.writeFileSync(opts.sarif, JSON.stringify(toSarif(report, VERSION), null, 2) + '\n');
          if (!opts.json) logger.success(`Wrote SARIF report to ${opts.sarif}`);
        }

        // Gate on new findings only when a baseline is supplied.
        let gateSummary = report.summary;
        let cmp: BaselineComparison | undefined;
        if (opts.baseline) {
          const baseline = fs.existsSync(opts.baseline)
            ? parseBaseline(fs.readFileSync(opts.baseline, 'utf8'))
            : { version: 2, entries: [], warnings: [] };
          cmp = compareToBaseline(report.findings, baseline, { root: report.target });
          gateSummary = summarize(gatedFindings(cmp));
          // Grandfathered findings are accepted risks: they do not block, but the release state says so.
          const before = report.release?.state;
          report = withRelease(report, { ...releaseCtx, accepted: cmp.known });
          if (!opts.json) {
            for (const w of cmp.warnings) logger.warn(w);
            logger.info(`Baseline: ${cmp.known.length} known finding(s) grandfathered.\n${describeComparison(cmp).join('\n')}`);
            if (report.release && report.release.state !== before) logger.info(report.release.line);
          }
        }

        if (opts.json) {
          const body = toCiJson(report, failOn, cmp, { failOnReleaseState: releaseThreshold });
          if (fixOutcome) body.fix = fixOutcome.fix;
          process.stdout.write(renderJson(body));
        }

        if (!opts.json && !failOnExplicit && !opts.ci) console.log(gateLine(gateSummary));

        if (shouldFail(gateSummary, failOn)) {
          const scope = opts.baseline ? 'new findings' : 'findings';
          logger.error(
            `Gate failed: ${scope} at or above "${failOn}" (${gateSummary.critical} critical, ${gateSummary.warning} warning, ${gateSummary.info} info).`,
          );
          process.exitCode = EXIT.GATE;
        } else if (opts.strictBaseline && cmp && cmp.stale.length > 0) {
          logger.error(`Gate failed: ${cmp.stale.length} stale baseline suppression(s) (--strict-baseline). Re-run with --write-baseline.`);
          process.exitCode = EXIT.GATE;
        } else if (releaseExitCode(report.release, releaseThreshold) !== EXIT.OK) {
          const code = releaseExitCode(report.release, releaseThreshold);
          logger.error(
            `Gate failed: release state "${report.release?.state}" is at or worse than "${releaseThreshold}" (--fail-on-release-state). ${report.release?.line ?? ''}`,
          );
          process.exitCode = code;
        }
      });
    });

  program
    .command('init')
    .description('Run the first-time setup wizard (choose model, store API key)')
    .action(async () => {
      await guard(async () => {
        await Onboarding.run();
      });
    });

  registerAgentInit(program);
  registerVerify(program);

  program
    .command('report')
    .description('Re-run a scan and export the markdown report')
    .argument('[path]', 'path to the project', '.')
    .action(async (path: string) => {
      await guard(async () => {
        const report = await Orchestrator.analyze(path, { noAi: true });
        const file = await ExportManager.saveMarkdown(report, path);
        logger.success(`Report saved to ${file}`);
      });
    });

  const policyCmd = program.command('policy').description('Authorization policy for the active matrix (docs/AUTHZ.md)');
  policyCmd
    .command('init')
    .description('Draft an authorization policy from the discovered routes into .deployready.json (marked as a DRAFT for you to review)')
    .argument('[path]', 'path to the project', '.')
    .option('--force', 'replace an existing active.policy', false)
    .option('--print', 'print the draft instead of writing it', false)
    .action(async (path: string, opts: { force?: boolean; print?: boolean }) => {
      await guard(async () => {
        const root = await FileWalker.resolveRoot(path);
        const graph = await CodeParser.analyze(root);
        const res = await runPolicyInit(root, graph.routes, { force: opts.force === true, print: opts.print === true });
        if (!res.written) {
          process.stdout.write(res.json);
          logger.stderr(`Summary: ${res.summary}.`);
          return;
        }
        logger.success(`Wrote a DRAFT policy (${res.resources} resource(s), ${res.excluded} route(s) excluded) to ${res.file}.`);
        logger.info(`Summary: ${res.summary}.`);
        logger.warn(hint('Each access level comes with a confidence and an evidence line (route names plus the data model). Review it, fill in identities (tokenEnv, params, objects), set "draft": false, then run `deployready analyze --active --dry-run` to see the matrix plan.'));
      });
    });

  program
    .command('config')
    .description('Show the active config (secrets are never printed)')
    .action(async () => {
      await guard(async () => {
        const c = await ConfigManager.load();
        logger.info(
          JSON.stringify(
            {
              model: c.model,
              claudeApiKey: c.claudeApiKey ? '«set»' : null,
              openaiApiKey: c.openaiApiKey ? '«set»' : null,
              ollamaPort: c.ollamaPort,
              ollamaModel: c.ollamaModel,
              cliCommand: c.cliCommand ?? null,
              cliModel: c.cliModel ?? null,
              codexEnabled: c.codexEnabled !== false,
              warnBeforeExternalSend: c.warnBeforeExternalSend,
              defaultPorts: c.defaultPorts,
              probeCommonPaths: c.probeCommonPaths,
            },
            null,
            2,
          ),
        );
      });
    });

  program
    .command('badge')
    .description('Run a static scan and print a markdown score badge for your README')
    .argument('[path]', 'path to the project', '.')
    .option('--write-svg <file>', 'also write a local SVG badge to this file (no network)')
    .action(async (path: string, opts) => {
      await guard(async () => {
        setQuiet(true);
        const report = await Orchestrator.analyze(path, { yes: true, noAi: true, noDynamic: true, json: true });
        setQuiet(false);
        console.log(badgeMarkdown(report.score));
        if (opts.writeSvg) {
          fs.writeFileSync(opts.writeSvg, badgeSvg(report.score));
          logger.success(`Wrote SVG badge to ${opts.writeSvg}`);
        }
      });
    });

  program
    .command('sbom')
    .description('Write a CycloneDX 1.5 SBOM (JSON) built offline from your lockfiles (package-lock.json, pnpm-lock.yaml, yarn.lock, requirements.txt, poetry.lock, uv.lock)')
    .argument('[path]', 'path to the project', '.')
    .option('--output <file>', 'write the SBOM to this file instead of stdout')
    .option('--timestamp', 'embed the current time in metadata (off by default so the output is reproducible)', false)
    .action(async (path: string, opts: { output?: string; timestamp?: boolean }) => {
      await guard(async () => {
        const root = await FileWalker.resolveRoot(path);
        const res = await generateSbom(root, { toolVersion: VERSION, timestamp: opts.timestamp ? new Date().toISOString() : undefined });
        for (const n of res.notes) logger.warn(n);
        if (!res.sources.length) throw new Error('No supported lockfile found (package-lock.json, pnpm-lock.yaml, yarn.lock, requirements.txt, poetry.lock, uv.lock). Nothing to put in an SBOM.');
        const json = JSON.stringify(res.bom, null, 2) + '\n';
        if (opts.output) {
          fs.writeFileSync(opts.output, json);
          logger.success(`Wrote CycloneDX SBOM (${(res.bom.components as unknown[]).length} components from ${res.sources.join(', ')}) to ${opts.output}`);
        } else {
          process.stdout.write(json);
        }
      });
    });

  program
    .command('mcp')
    .description('Start the MCP server (stdio) so your coding agent can scan, fix and verify')
    .argument('[path]', 'server root: tool calls may only use this directory and its subdirectories', '.')
    .option('--allow-fixes', 'also expose apply_safe_fixes, which writes files (with backups) in the project', false)
    .option('--allow-live', 'also expose tools that send requests: scan_live, supabase_check_live, live verify', false)
    .action(async (path: string, opts: { allowFixes?: boolean; allowLive?: boolean }) => {
      await guard(async () => {
        await startMcpServer(path, { allowFixes: opts.allowFixes === true, allowLive: opts.allowLive === true });
      });
    });

  const auth = program
    .command('auth')
    .description('Save a logged-in browser session (cookies + localStorage) for authenticated testing; sessions are secrets');

  auth
    .command('record')
    .description('Open a browser, log in by hand, press Enter: saves .deployready/sessions/<name>.json (mode 0600)')
    .argument('<name>', 'session name')
    .requiredOption('--url <loginUrl>', 'login page URL (loopback, or a host you own)')
    .option('--i-own-this-target <host>', 'confirm you own a non-loopback host (repeatable, comma-separated)', collect, [] as string[])
    .option('--root <dir>', 'project root that holds .deployready/', '.')
    .option('--install-browser', 'install Playwright + Chromium into ~/.deployready/runtime if missing (no prompt)', false)
    .action(async (name: string, opts: { url: string; iOwnThisTarget: string[]; root: string; installBrowser?: boolean }) => {
      await guard(async () => {
        const file = await recordSession({
          root: opts.root,
          name,
          url: opts.url,
          ownedHosts: parseOwnedHosts(opts.iOwnThisTarget),
          log: (m) => logger.info(m),
          install: resolveInstallMode(opts.installBrowser),
        });
        logger.success(`Session "${name}" saved to ${file} (values are not shown).`);
        logger.info(describeSession(loadSession(opts.root, name)));
      });
    });

  auth
    .command('login')
    .description('Scripted form login for a TEST account (credentials from env vars only)')
    .argument('<name>', 'session name')
    .requiredOption('--url <loginUrl>', 'login page URL (loopback, or a host you own)')
    .requiredOption('--username-env <VAR>', 'env var holding the username')
    .requiredOption('--password-env <VAR>', 'env var holding the password')
    .option('--username-selector <css>', 'CSS selector of the username field')
    .option('--password-selector <css>', 'CSS selector of the password field')
    .option('--submit-selector <css>', 'CSS selector of the submit button')
    .option('--i-own-this-target <host>', 'confirm you own a non-loopback host (repeatable, comma-separated)', collect, [] as string[])
    .option('--root <dir>', 'project root that holds .deployready/', '.')
    .option('--install-browser', 'install Playwright + Chromium into ~/.deployready/runtime if missing (no prompt)', false)
    .action(
      async (
        name: string,
        opts: {
          url: string;
          usernameEnv: string;
          passwordEnv: string;
          usernameSelector?: string;
          passwordSelector?: string;
          submitSelector?: string;
          iOwnThisTarget: string[];
          root: string;
          installBrowser?: boolean;
        },
      ) => {
        await guard(async () => {
          const username = process.env[opts.usernameEnv];
          const password = process.env[opts.passwordEnv];
          if (!username || !password) {
            throw new Error(`Set the ${opts.usernameEnv} and ${opts.passwordEnv} environment variables (credentials are never taken from flags).`);
          }
          const file = await scriptedLogin({
            root: opts.root,
            name,
            url: opts.url,
            username,
            password,
            ...(opts.usernameSelector ? { usernameSelector: opts.usernameSelector } : {}),
            ...(opts.passwordSelector ? { passwordSelector: opts.passwordSelector } : {}),
            ...(opts.submitSelector ? { submitSelector: opts.submitSelector } : {}),
            ownedHosts: parseOwnedHosts(opts.iOwnThisTarget),
            install: resolveInstallMode(opts.installBrowser),
          });
          logger.success(`Session "${name}" saved to ${file} (values are not shown).`);
          logger.info(describeSession(loadSession(opts.root, name)));
        });
      },
    );

  auth
    .command('magic-link')
    .description('Open an emailed sign-in link (magic link / OTP link) in a headless browser and save the session: for passwordless and OAuth-only apps')
    .argument('<name>', 'session name')
    .requiredOption('--url <appUrl>', 'the app base URL the link redirects to (loopback, or a host you own)')
    .requiredOption('--link-env <VAR>', 'env var holding the sign-in link (it is a secret; never passed as a flag)')
    .option('--i-own-this-target <host>', 'confirm you own a non-loopback host (repeatable, comma-separated)', collect, [] as string[])
    .option('--root <dir>', 'project root that holds .deployready/', '.')
    .option('--install-browser', 'install Playwright + Chromium into ~/.deployready/runtime if missing (no prompt)', false)
    .action(async (name: string, opts: { url: string; linkEnv: string; iOwnThisTarget: string[]; root: string; installBrowser?: boolean }) => {
      await guard(async () => {
        const link = process.env[opts.linkEnv]?.trim();
        if (!link) throw new Error(`Set the ${opts.linkEnv} environment variable to the sign-in link (links are never taken from flags).`);
        const file = await magicLinkLogin({
          root: opts.root,
          name,
          url: opts.url,
          link,
          ownedHosts: parseOwnedHosts(opts.iOwnThisTarget),
          install: resolveInstallMode(opts.installBrowser),
        });
        logger.success(`Session "${name}" saved to ${file} (values are not shown).`);
        logger.info(describeSession(loadSession(opts.root, name)));
      });
    });

  auth
    .command('supabase')
    .description('Sign a Supabase TEST user in (email + password from env vars) and save the session as supabase-js/@supabase/ssr store it: no login form or browser needed')
    .argument('<name>', 'session name')
    .requiredOption('--url <appUrl>', 'the app base URL (loopback, or a host you own)')
    .requiredOption('--email-env <VAR>', 'env var holding the test user email')
    .requiredOption('--password-env <VAR>', 'env var holding the test user password')
    .option('--supabase-url <url>', 'Supabase API URL (default: $SUPABASE_URL / $NEXT_PUBLIC_SUPABASE_URL / $VITE_SUPABASE_URL)')
    .option('--anon-key-env <VAR>', 'env var holding the anon/publishable key (default: SUPABASE_ANON_KEY, NEXT_PUBLIC_…, VITE_…)')
    .option('--storage-key <key>', 'override the storage/cookie key (default sb-<project-ref>-auth-token)')
    .option('--cookie-encoding <enc>', 'auto (default: from the project\'s package.json), base64url (@supabase/ssr ≥0.5), raw (@supabase/ssr <0.5) or auth-helpers (@supabase/auth-helpers-*)', 'auto')
    .option('--verify-in-browser', 'also open the app in headless Chromium with the session and save what the app keeps (needs Playwright)', false)
    .option('--i-own-this-target <host>', 'confirm you own a non-loopback host, e.g. your staging Supabase host (repeatable)', collect, [] as string[])
    .option('--root <dir>', 'project root that holds .deployready/', '.')
    .option('--install-browser', 'with --verify-in-browser: install Playwright + Chromium if missing (no prompt)', false)
    .action(
      async (
        name: string,
        opts: {
          url: string;
          emailEnv: string;
          passwordEnv: string;
          supabaseUrl?: string;
          anonKeyEnv?: string;
          storageKey?: string;
          cookieEncoding: string;
          verifyInBrowser?: boolean;
          iOwnThisTarget: string[];
          root: string;
          installBrowser?: boolean;
        },
      ) => {
        await guard(async () => {
          const env = process.env;
          const email = env[opts.emailEnv]?.trim();
          const password = env[opts.passwordEnv];
          if (!email || !password) throw new Error(`Set the ${opts.emailEnv} and ${opts.passwordEnv} environment variables (credentials are never taken from flags).`);
          const supabaseUrl = opts.supabaseUrl ?? env.SUPABASE_URL ?? env.NEXT_PUBLIC_SUPABASE_URL ?? env.VITE_SUPABASE_URL;
          if (!supabaseUrl) throw new Error('Pass --supabase-url or set SUPABASE_URL.');
          const keyVars = opts.anonKeyEnv ? [opts.anonKeyEnv] : ['SUPABASE_ANON_KEY', 'NEXT_PUBLIC_SUPABASE_ANON_KEY', 'VITE_SUPABASE_ANON_KEY', 'SUPABASE_PUBLISHABLE_KEY'];
          const anonKey = keyVars.map((k) => env[k]?.trim()).find(Boolean);
          if (!anonKey) throw new Error(`Set ${keyVars.join(' or ')} to the project's anon/publishable key.`);
          let cookieEncoding: CookieEncoding;
          if (opts.cookieEncoding === 'auto') {
            let pkg: Record<string, Record<string, unknown>> | null = null;
            try {
              pkg = JSON.parse(fs.readFileSync(nodePath.join(opts.root, 'package.json'), 'utf8')) as Record<string, Record<string, unknown>>;
            } catch {
              pkg = null;
            }
            const d = detectCookieEncoding(pkg);
            cookieEncoding = d.encoding;
            logger.info(`Cookie format: ${d.encoding} (${d.why}); override with --cookie-encoding.`);
          } else if ((COOKIE_ENCODINGS as readonly string[]).includes(opts.cookieEncoding)) {
            cookieEncoding = opts.cookieEncoding as CookieEncoding;
          } else {
            throw new Error('--cookie-encoding must be auto, base64url, raw or auth-helpers.');
          }
          const ownedHosts = parseOwnedHosts(opts.iOwnThisTarget);
          const { file, state } = await supabaseLogin({
            root: opts.root,
            name,
            appUrl: opts.url,
            supabaseUrl,
            anonKey,
            email,
            password,
            ownedHosts,
            ...(opts.storageKey ? { storageKey: opts.storageKey } : {}),
            cookieEncoding,
          });
          let saved = file;
          if (opts.verifyInBrowser) {
            saved = await verifySessionInBrowser({ root: opts.root, name, url: opts.url, state, ownedHosts, install: resolveInstallMode(opts.installBrowser) });
          }
          logger.success(`Session "${name}" saved to ${saved} (values are not shown).`);
          logger.info(describeSession(loadSession(opts.root, name)));
        });
      },
    );

  registerDiff(program);
  registerTelemetry(program);
  registerFeedback(program);

  return program;
}

function collect(value: string, prev: string[]): string[] {
  return [...prev, value];
}

/** Run an async action, turning any error into a clean message + exit code. */
async function guard(fn: () => Promise<void>): Promise<void> {
  try {
    await fn();
  } catch (err) {
    logger.error((err as Error).message || 'Unexpected error.');
    process.exitCode = 1;
  }
}
