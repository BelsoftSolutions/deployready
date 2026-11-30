/**
 * One Babel parse per file per scan. The static checks (line-rule code context, taint, payments, AI-app) each
 * used to parse the same source on their own; they now share this small LRU, keyed by the source text, so a
 * file that goes through all of them is parsed once. Same options as before, so the trees are identical.
 * Callers only read the tree. Returns null when Babel throws (errorRecovery makes that rare).
 */
import { parse } from '@babel/parser';
import type { File } from '@babel/types';

const MAX_ENTRIES = 6;
const MAX_CHARS = 1_500_000; // total source length held at once, so a few huge files cannot pin memory

const cache = new Map<string, File | null>();
let held = 0;
let enabled = true;
const stats = { parses: 0, hits: 0 };

export function parseSourceCached(source: string): File | null {
  if (enabled && cache.has(source)) {
    stats.hits++;
    const hit = cache.get(source) as File | null;
    cache.delete(source); // refresh recency
    cache.set(source, hit);
    return hit;
  }
  stats.parses++;
  let ast: File | null;
  try {
    ast = parse(source, {
      sourceType: 'unambiguous',
      errorRecovery: true,
      plugins: ['typescript', 'jsx', 'decorators-legacy', 'classProperties', 'topLevelAwait', 'importAssertions'],
    });
  } catch {
    ast = null;
  }
  if (!enabled) return ast;
  cache.set(source, ast);
  held += source.length;
  while (cache.size > MAX_ENTRIES || (held > MAX_CHARS && cache.size > 1)) {
    const oldest = cache.keys().next().value as string;
    cache.delete(oldest);
    held -= oldest.length;
  }
  return ast;
}

/** Test hooks: switch the cache off (every call parses), reset it, read the counters. */
export function setAstCacheEnabled(on: boolean): void {
  enabled = on;
  clearAstCache();
}
export function clearAstCache(): void {
  cache.clear();
  held = 0;
  stats.parses = 0;
  stats.hits = 0;
}
export function astCacheStats(): { parses: number; hits: number } {
  return { ...stats };
}
