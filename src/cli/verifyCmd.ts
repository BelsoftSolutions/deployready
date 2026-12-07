/**
 * `deployready verify <finding-id-or-rule> [path]`: re-scan and say whether a finding is gone.
 *
 * FIXED / STILL PRESENT / CHANGED / INCONCLUSIVE, with the evidence line. Exit 0 = fixed,
 * 1 = still present (or changed), 2 = inconclusive. Static findings are re-scanned from disk.
 * Live findings are re-checked only when the user passes `--url` (loopback only, same rule as
 * `analyze --url`) and the original finding is known (`--from <report.json>`).
 *
 * `--from` takes a report written by `deployready analyze --json`; with it, the original finding
 * (rule, file, evidence) is known, so FIXED is proven rather than assumed.
 */
import * as fs from 'fs';
import * as path from 'path';
import * as crypto from 'crypto';
import type { Command } from 'commander';
import { Orchestrator } from '../core/Orchestrator';
import { Verifier, activeContextFromEnv } from '../core/Verifier';
import { treeFingerprint, UNCHANGED_DETAIL } from '../core/treeFingerprint';
import type { VerifyContext } from '../core/Verifier';
import { assertLoopback } from '../dynamic/httpClient';
import { redact } from '../utils/redact';
import { logger } from '../utils/logger';
import type { Finding, ScanReport } from '../types';

export type VerifyOutcome = 'FIXED' | 'STILL PRESENT' | 'CHANGED' | 'INCONCLUSIVE';

export interface VerifyReport {
  outcome: VerifyOutcome;
  exitCode: 0 | 1 | 2;
  query: string;
  /** What was checked, in plain English. */
  detail: string;
  /** The finding's evidence line (redacted), when there is one. */
  evidence?: string;
  rule?: string;
  file?: string;
  line?: number;
}

const EXIT: Record<VerifyOutcome, 0 | 1 | 2> = { FIXED: 0, 'STILL PRESENT': 1, CHANGED: 1, INCONCLUSIVE: 2 };

const outcome = (o: VerifyOutcome, query: string, detail: string, f?: Finding): VerifyReport => ({
  outcome: o,
  exitCode: EXIT[o],
  query,
  detail,
  ...(f?.evidence ? { evidence: redact(f.evidence).slice(0, 200) } : {}),
  ...(f?.rule ? { rule: f.rule } : {}),
  ...(f?.file ? { file: f.file } : {}),
  ...(f?.line ? { line: f.line } : {}),
});

function scored(findings: Finding[]): Finding[] {
  return findings.filter((f) => !f.note);
}

/** Same issue = same rule and file (and same evidence when the original has it). */
const sameIssue = (a: Finding, b: Finding): boolean => a.rule === b.rule && a.file === b.file && (a.evidence ? a.evidence === b.evidence : true);

/** Pure judgement for static findings. `original` is the finding from `--from`, when given. */
export function judgeStatic(query: string, fresh: Finding[], original?: Finding): VerifyReport {
  const now = scored(fresh);
  const byId = now.find((f) => f.id === query);
  if (byId) return outcome('STILL PRESENT', query, `${byId.title} is still found.`, byId);
  if (original) {
    const same = now.find((f) => sameIssue(original, f));
    if (same) return outcome('STILL PRESENT', query, `The same issue is still found${same.line !== original.line ? ' (it moved to another line)' : ''}.`, same);
    const sameFile = now.find((f) => f.rule === original.rule && f.file === original.file);
    if (sameFile) return outcome('CHANGED', query, `The original finding is gone, but this rule still fires in ${original.file ?? 'the same file'} with different evidence. Check it.`, sameFile);
    return outcome('FIXED', query, 'The finding is no longer reported on a fresh scan.', original);
  }
  const byRule = now.filter((f) => f.rule === query);
  if (byRule.length > 0) {
    return outcome('STILL PRESENT', query, `${byRule.length} finding(s) for rule "${query}" still reported.`, byRule[0]);
  }
  if (fresh.some((f) => f.rule === query)) {
    return outcome('INCONCLUSIVE', query, `Rule "${query}" only produced a could-not-check note, so nothing was proven.`);
  }
  // A rule name with no findings: nothing to fix. An id we have never seen cannot be proven fixed.
  if (/^[0-9a-f]{12}$/.test(query)) {
    return outcome('INCONCLUSIVE', query, 'This id is not in a fresh scan, and without the original report there is no way to tell "fixed" from "never existed". Pass --from <report.json> (a report from `deployready analyze --json`), or verify by rule name.');
  }
  return outcome('FIXED', query, `No finding for rule "${query}" in a fresh scan.`);
}

function deriveId(f: Pick<Finding, 'category' | 'rule' | 'file' | 'line' | 'endpoint'>): string {
  const key = `${f.category}:${f.rule}:${f.file ?? ''}:${f.line ?? ''}:${f.endpoint ?? ''}`;
  return crypto.createHash('sha1').update(key).digest('hex').slice(0, 12);
}

interface Original {
  finding?: Finding;
  /** More than one finding in the report has this id (0.8.0 silently picked the first one). */
  ambiguous?: number;
  /** When the scan behind the report started (ms since epoch), if the report says. */
  startedAtMs?: number;
}

export function loadOriginal(file: string, query: string): Original {
  const parsed = JSON.parse(fs.readFileSync(file, 'utf8')) as Partial<ScanReport>;
  // Older reports carry no `id` field on findings; the id is a hash of the finding's location (see utils/finding.ts).
  const all = (Array.isArray(parsed.findings) ? parsed.findings : []).map((f) => ({ ...f, id: f.id ?? deriveId(f) }));
  const started = typeof parsed.startedAt === 'string' ? Date.parse(parsed.startedAt) : NaN;
  const base: Original = Number.isFinite(started) ? { startedAtMs: started } : {};
  const byId = all.filter((f) => f.id === query);
  if (byId.length > 1) return { ...base, ambiguous: byId.length };
  return { ...base, finding: byId[0] ?? all.find((f) => f.rule === query) };
}

/** No file in the project was modified after the original scan started: nothing can have been fixed. */
export function projectUnchangedSince(target: string, startedAtMs: number | undefined, reportFile?: string): boolean {
  if (startedAtMs === undefined) return false;
  const fp = treeFingerprint(target, reportFile ? [reportFile] : []);
  return fp !== undefined && fp.newestMtimeMs > 0 && fp.newestMtimeMs < startedAtMs;
}

async function run(query: string, target: string, opts: { from?: string; url?: string; json?: boolean }): Promise<VerifyReport> {
  const loaded = opts.from ? loadOriginal(opts.from, query) : undefined;
  if (loaded?.ambiguous) {
    return outcome('INCONCLUSIVE', query, `${loaded.ambiguous} findings in ${opts.from} share the id "${query}", so it is not clear which one to check. Verify by rule name, or re-scan and use the new ids.`);
  }
  const original = loaded?.finding;
  if (opts.from && !original) {
    return outcome('INCONCLUSIVE', query, `"${query}" is not in ${opts.from}, so there is nothing to compare against.`);
  }
  if (opts.url) {
    try {
      assertLoopback(opts.url);
    } catch (err) {
      throw new Error(`--url must be a loopback address (localhost, 127.0.0.1 or [::1]); ${(err as Error).message}`);
    }
  }
  const unchanged = projectUnchangedSince(target, loaded?.startedAtMs, opts.from);
  const report = await Orchestrator.analyze(target, { yes: true, json: true, noAi: true, noDynamic: true });
  const guard = (r: VerifyReport): VerifyReport => (r.outcome === 'FIXED' && unchanged ? outcome('INCONCLUSIVE', query, UNCHANGED_DETAIL, original) : r);
  if (original && original.source.startsWith('engine:')) {
    // A dependency / engine finding: the full re-scan above re-ran the engines; gone counts only when they completed.
    const deps = (report.coverage ?? []).find((c) => c.kind === 'dependencies' || c.id === 'dependencies');
    const res = judgeStatic(query, report.findings, original);
    if (res.outcome === 'FIXED' && deps?.state !== 'passed') {
      return outcome('INCONCLUSIVE', query, `The ${original.source.slice('engine:'.length)} engine did not complete on this re-scan (${deps ? deps.state : 'not run'}), so a missing finding is not proof of a fix.`, original);
    }
    return guard(res);
  }
  if (original && original.source !== 'static') {
    if (!opts.url) {
      return outcome('INCONCLUSIVE', query, 'This is a live finding. Re-checking it sends requests to your running app, so pass --url http://127.0.0.1:<port> to allow that.', original);
    }
    const ctx: VerifyContext = { target, dynamic: { baseUrl: opts.url, routes: report.graph.routes } };
    const active = activeContextFromEnv(opts.url, report.graph.routes);
    if (active) ctx.active = active;
    const res = await Verifier.verify(original, ctx);
    const o: VerifyOutcome = res.status === 'fixed' ? 'FIXED' : res.status === 'still-present' ? 'STILL PRESENT' : 'INCONCLUSIVE';
    return outcome(o, query, res.detail ?? (o === 'FIXED' ? 'The live re-check no longer reproduces it.' : 'Re-checked live.'), original);
  }
  return guard(judgeStatic(query, report.findings, original));
}

export function registerVerify(program: Command): void {
  program
    .command('verify')
    .description('Re-scan and check whether one finding (id or rule) is fixed. Exit 0 = fixed, 1 = still present, 2 = inconclusive')
    .argument('<finding-id-or-rule>', 'a finding id from a scan, or a rule id such as weak-hash')
    .argument('[path]', 'path to the project', '.')
    .option('--from <report.json>', 'the report (from `analyze --json`) the finding came from; lets verify prove FIXED for an id')
    .option('--url <url>', 'live findings only: base URL of the running app to re-check; loopback only')
    .option('--json', 'print the result as JSON', false)
    .action(async (query: string, p: string, opts: { from?: string; url?: string; json?: boolean }) => {
      try {
        const res = await run(query, path.resolve(p), opts);
        if (opts.json) {
          process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
        } else {
          logger.info(`${res.outcome}: ${res.query}`);
          logger.info(res.detail);
          if (res.file) logger.info(`  at ${res.file}${res.line ? `:${res.line}` : ''}${res.rule ? ` (${res.rule})` : ''}`);
          if (res.evidence) logger.info(`  evidence: ${res.evidence}`);
        }
        process.exitCode = res.exitCode;
      } catch (err) {
        logger.error((err as Error).message || 'Unexpected error.');
        process.exitCode = 2;
      }
    });
}
