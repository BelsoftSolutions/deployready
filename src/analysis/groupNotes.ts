/**
 * Collapse identical informational notes that repeat once per file into one finding with a count and a file list
 * (for example the CORS `*` note on every Supabase Edge Function). Mutates `findings` in place; only info findings with the same
 * rule and title and at least two files are grouped, anything above info is never merged.
 */
import type { Finding } from '../types';
import { makeNote } from '../utils/finding';

const GROUPABLE = new Set(['cors-wildcard']);
const MAX_LISTED = 25;

export function groupRepeatedNotes(findings: Finding[]): void {
  const groups = new Map<string, Finding[]>();
  for (const f of findings) {
    if (f.severity !== 'info' || !f.file || !GROUPABLE.has(f.rule)) continue;
    const key = `${f.rule}|${f.title}`;
    const g = groups.get(key);
    if (g) g.push(f);
    else groups.set(key, [f]);
  }
  const drop = new Set<Finding>();
  for (const g of groups.values()) {
    const files = [...new Set(g.map((f) => f.file!))];
    if (files.length < 2) continue;
    const head = g[0]!;
    const shown = files.slice(0, MAX_LISTED).join(', ') + (files.length > MAX_LISTED ? `, and ${files.length - MAX_LISTED} more` : '');
    head.title = `${head.title} (${files.length} files)`;
    head.description = `${head.description} The same note applies to ${files.length} files: ${shown}.`;
    head.dedupeKey = `grouped:${head.rule}`;
    for (const f of g.slice(1)) drop.add(f);
  }
  if (drop.size === 0) return;
  let w = 0;
  for (const f of findings) if (!drop.has(f)) findings[w++] = f;
  findings.length = w;
}

const CAP_EXEMPT = new Set(['hardcoded-secret', 'possible-hardcoded-secret', 'secret-in-git-history', 'env-not-ignored', 'firebase-service-account-committed']);
/** Each Edge Function that skips the caller check is its own endpoint to fix: below the dominance cap an app with many open functions lists every one of them. */
const PER_ENDPOINT = new Set(['edge-function-no-auth', 'edge-function-token-vending']);
const CAP_AFTER = 5;
const CAP_SHOWN = 3;
const CAP_TOTAL = 25;
const DATA_FILE_RE = /\.(?:sql|json|csv|ya?ml|toml|ini|md|txt|xml|dump|bak)$/i;

/**
 * One rule firing as critical many times in one app (the same SQL pattern repeated across a migration, a family of near-identical functions)
 * should not bury everything else. When a rule has more than five criticals, the first three stay and the rest are replaced by one info
 * note that lists where they are. Secrets are exempt: each leaked credential is its own problem. Mutates `findings` in place.
 */
export function capRepeatedCriticals(findings: Finding[]): void {
  const byRule = new Map<string, Finding[]>();
  // Dominance cap: when one project yields more than CAP_TOTAL criticals, the secret rules are no longer exempt for data / config files (SQL, JSON, YAML...); they are grouped per rule + directory
  // (more than five in one folder: the first three stay, the rest become one note), so a single migration folder or config dir cannot bury everything else.
  const total = findings.filter((f) => f.severity === 'critical' && !f.note).length;
  const dominated = total > CAP_TOTAL;
  const dirOf = (f: Finding): string => (f.file ?? '').replace(/\\/g, '/').split('/').slice(0, -1).join('/');
  for (const f of findings) {
    if (f.severity !== 'critical' || f.note) continue;
    if (PER_ENDPOINT.has(f.rule) && !dominated) continue;
    const exempt = CAP_EXEMPT.has(f.rule);
    // secrets in source code stay one finding each; only repeated hits in data / config files (SQL migrations, dumps, JSON, YAML) are grouped
    if (exempt && (!dominated || !DATA_FILE_RE.test(f.file ?? ''))) continue;
    const key = exempt ? `${f.rule}\u0000${dirOf(f)}` : f.rule;
    const g = byRule.get(key);
    if (g) g.push(f);
    else byRule.set(key, [f]);
  }
  const drop = new Set<Finding>();
  const notes: Finding[] = [];
  for (const [key, g] of byRule) {
    const rule = key.split('\u0000')[0]!;
    if (g.length <= CAP_AFTER) continue;
    const rest = g.slice(CAP_SHOWN);
    for (const f of rest) drop.add(f);
    const where = rest.slice(0, MAX_LISTED).map((f) => (f.file ? `${f.file}${f.line ? ':' + f.line : ''}` : f.title)).join(', ') + (rest.length > MAX_LISTED ? `, and ${rest.length - MAX_LISTED} more` : '');
    const head = g[0]!;
    notes.push(
      makeNote({
        rule,
        title: `${rest.length} more "${rule}" findings of the same kind (grouped)`,
        category: head.category,
        source: head.source,
        description: `"${rule}" was found ${g.length} times; the first ${CAP_SHOWN} are listed above as critical and these ${rest.length} follow the same pattern: ${where}. ${CAP_EXEMPT.has(rule) ? 'Each one is a separate credential: rotate every one of them.' : 'Fix the pattern once and re-scan.'}`,
        recommendation: head.recommendation,
        file: rest[0]!.file,
        dedupeKey: `capped:${key}`,
      }),
    );
  }
  if (drop.size === 0) return;
  let w = 0;
  for (const f of findings) if (!drop.has(f)) findings[w++] = f;
  findings.length = w;
  findings.push(...notes);
}

const WARN_CAP_AFTER = 8;
const WARN_CAP_SHOWN = 5;
/** Secret / credential rules: each leaked value is its own problem, so they are never grouped. */
const WARN_CAP_EXEMPT_RE = /secret|credential|password|api-?key|token|private-key|service-role|key-in-client|git-history/i;

/** How much evidence a warning carries; higher is listed first when a noisy rule is capped. */
function evidenceScore(f: Finding): number {
  let s = 0;
  if (f.proven) s += 4;
  if (f.wouldBe === 'critical') s += 3;
  if (f.evidence) s += 2;
  if (f.line) s += 1;
  if (/may be guarded elsewhere|could not be checked|no sign-in check in its handler/i.test(f.title)) s -= 2;
  if (/^\s*(?:note|review)\b/i.test(f.title)) s -= 1;
  return s;
}

/**
 * One rule producing more than eight warnings in one app (the same missing-check pattern on dozens of routes) should not bury the rest of the report:
 * the five with the most evidence stay, the others are replaced by one info note with the count and where they are. Only static findings are grouped;
 * secret / credential rules are exempt (every leaked value counts). Run after capRepeatedCriticals. Mutates `findings` in place.
 */
export function capRepeatedWarnings(findings: Finding[]): void {
  const byRule = new Map<string, Finding[]>();
  for (const f of findings) {
    if (f.severity !== 'warning' || f.note || f.source !== 'static' || CAP_EXEMPT.has(f.rule) || WARN_CAP_EXEMPT_RE.test(f.rule)) continue;
    const g = byRule.get(f.rule);
    if (g) g.push(f);
    else byRule.set(f.rule, [f]);
  }
  const drop = new Set<Finding>();
  const notes: Finding[] = [];
  for (const [rule, g] of byRule) {
    if (g.length <= WARN_CAP_AFTER) continue;
    const ranked = g.map((f, i) => ({ f, i, s: evidenceScore(f) })).sort((a, b) => b.s - a.s || a.i - b.i);
    const keep = new Set(ranked.slice(0, WARN_CAP_SHOWN).map((x) => x.f));
    const rest = g.filter((f) => !keep.has(f));
    for (const f of rest) drop.add(f);
    const files = new Set(rest.map((f) => f.file ?? ''));
    const where = rest.slice(0, MAX_LISTED).map((f) => (f.file ? `${f.file}${f.line ? ':' + f.line : ''}` : f.title)).join(', ') + (rest.length > MAX_LISTED ? `, and ${rest.length - MAX_LISTED} more` : '');
    const head = g[0]!;
    notes.push(
      makeNote({
        rule,
        title: `${rest.length} more "${rule}" warnings of the same kind (grouped, ${files.size} file${files.size === 1 ? '' : 's'})`,
        category: head.category,
        source: head.source,
        description: `"${rule}" produced ${g.length} warnings in this project; the ${WARN_CAP_SHOWN} with the most evidence are listed above and these ${rest.length} follow the same pattern: ${where}. Fix the pattern once (a shared guard, a middleware, a layout) and re-scan; if one of them is the real problem it will surface again.`,
        recommendation: head.recommendation,
        file: rest[0]!.file,
        dedupeKey: `capped-warnings:${rule}`,
      }),
    );
  }
  if (drop.size === 0) return;
  let w = 0;
  for (const f of findings) if (!drop.has(f)) findings[w++] = f;
  findings.length = w;
  findings.push(...notes);
}
