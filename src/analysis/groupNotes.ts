/**
 * Collapse identical informational notes that repeat once per file into one finding with a count and a file list
 * (for example the CORS `*` note on every Supabase Edge Function). Mutates `findings` in place; only info findings with the same
 * rule and title and at least two files are grouped, anything above info is never merged.
 */
import type { Finding } from '../types';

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
