/**
 * A cheap "did anything change?" fingerprint of a project tree: every file's path, size and modification time
 * (no content is read). `verify` uses it so it never reports a finding as fixed when nothing in the project
 * changed since the scan: in that case the finding disappearing means the re-scan saw less, not that it was fixed.
 *
 * Bounded (file count and depth). Returns undefined when the tree is too large to fingerprint, so callers fall back
 * to the old behaviour instead of guessing.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

/** Folders that hold dependencies, build output or tool caches: changing them does not fix a finding. */
const SKIP_DIRS = new Set([
  'node_modules', 'dist', 'build', '.next', 'out', 'coverage', 'vendor', '__pycache__', '.venv', 'venv', '.cache',
  '.firebase', '.vercel', '.netlify', '.svelte-kit', '.nuxt', '.output', '.turbo', '.pytest_cache', '.mypy_cache',
]);
const MAX_FILES = 50_000;
const MAX_DEPTH = 40;

export interface TreeFingerprint {
  hash: string;
  files: number;
  /** Newest modification time seen (ms since epoch). */
  newestMtimeMs: number;
}

/** DeployReady's own output inside the project (reports, baselines, caches) never counts as a change. */
function isOwnOutput(name: string): boolean {
  return /^\.?deployready/i.test(name);
}

export function treeFingerprint(root: string, ignore: string[] = []): TreeFingerprint | undefined {
  const skip = new Set(ignore.map((p) => path.resolve(p)));
  const entries: string[] = [];
  let newest = 0;
  let count = 0;
  const add = (rel: string, st: fs.Stats): void => {
    entries.push(`${rel}\0${st.size}\0${Math.round(st.mtimeMs)}`);
    if (st.mtimeMs > newest) newest = st.mtimeMs;
  };
  const walk = (dir: string, rel: string, depth: number): boolean => {
    if (depth > MAX_DEPTH) return true;
    let names: fs.Dirent[];
    try {
      names = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return true;
    }
    for (const d of names) {
      if (isOwnOutput(d.name)) continue;
      const abs = path.join(dir, d.name);
      if (skip.has(abs)) continue;
      const r = rel ? `${rel}/${d.name}` : d.name;
      if (d.isDirectory()) {
        if (SKIP_DIRS.has(d.name)) continue;
        if (d.name === '.git') {
          // Untracking a file (`git rm --cached`) only changes the index.
          try {
            add('.git/index', fs.statSync(path.join(abs, 'index')));
          } catch {
            /* no index */
          }
          continue;
        }
        if (!walk(abs, r, depth + 1)) return false;
      } else if (d.isFile()) {
        if (++count > MAX_FILES) return false;
        try {
          add(r, fs.statSync(abs));
        } catch {
          /* vanished */
        }
      }
    }
    return true;
  };
  try {
    if (!walk(path.resolve(root), '', 0)) return undefined;
  } catch {
    return undefined;
  }
  entries.sort();
  const hash = crypto.createHash('sha256').update(entries.join('\n')).digest('hex');
  return { hash, files: count, newestMtimeMs: newest };
}

/** Plain-English reason used when a finding vanished from a re-scan but nothing in the project changed. */
export const UNCHANGED_DETAIL =
  'Nothing in the project changed since the scan, so this cannot be a fix: the re-check simply did not report the finding (a different scan scope, a grouped finding or an engine that did not run). Fix the code, then verify again.';
