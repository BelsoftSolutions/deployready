/**
 * Small, shell-free git helpers for diff mode and the pre-commit hook.
 * Everything goes through execFile with argument arrays (Windows-safe, no quoting, no injection).
 * Paths returned are repo-relative or project-relative POSIX paths (`path.posix`).
 */
import { execFile } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const MAX_BUFFER = 64 * 1024 * 1024;

/** Run git; resolves stdout, rejects with the stderr text on failure. Hook-provided GIT_* index/work-tree variables can be stripped. */
export function git(cwd: string, args: string[], opts: { cleanEnv?: boolean } = {}): Promise<string> {
  const env = { ...process.env };
  if (opts.cleanEnv) {
    for (const k of Object.keys(env)) if (/^GIT_(INDEX_FILE|WORK_TREE|DIR|PREFIX|OBJECT_DIRECTORY)$/.test(k)) delete env[k];
  }
  return new Promise((resolve, reject) => {
    execFile('git', ['-c', 'core.quotepath=off', ...args], { cwd, maxBuffer: MAX_BUFFER, env, windowsHide: true }, (err, stdout, stderr) => {
      if (err) reject(new Error((String(stderr) || err.message).trim()));
      else resolve(String(stdout));
    });
  });
}

/** Absolute repo top-level (forward slashes) for a directory inside a work tree, or undefined. */
export async function repoTop(dir: string): Promise<string | undefined> {
  try {
    const out = (await git(dir, ['rev-parse', '--show-toplevel'])).trim();
    return out ? path.resolve(out) : undefined;
  } catch {
    return undefined;
  }
}

/** Resolve Windows 8.3 short names (RUNNER~1) and symlinks so git's long paths compare equal to ours. */
function canon(p: string): string {
  try { return fs.realpathSync.native(p); } catch { return path.resolve(p); }
}

const splitZ = (s: string): string[] => s.split('\0').filter(Boolean);

/** Repo-relative POSIX path -> project-relative POSIX path, or undefined when outside the project. */
export function toProjectRel(top: string, projectRoot: string, repoRel: string): string | undefined {
  const abs = path.resolve(canon(top), ...repoRel.split('/'));
  const rel = path.relative(canon(projectRoot), abs);
  if (!rel || rel.startsWith('..') || path.isAbsolute(rel)) return undefined;
  return rel.split(path.sep).join('/');
}

export interface ChangedSet {
  /** Project-relative POSIX paths of added/copied/modified/renamed files that still exist. */
  files: string[];
  /** The ref findings are compared against (undefined for pure staged/working-tree modes with no ref). */
  baseRef: string;
}

/**
 * Files changed versus `base` (a ref, `HEAD`, or the index when `staged`).
 *  - staged: `git diff --cached` (what the commit will contain)
 *  - base HEAD: staged + unstaged + untracked
 *  - other ref: `base...HEAD` (merge-base) plus any working-tree changes
 */
export async function changedFiles(projectRoot: string, base: string, staged: boolean): Promise<ChangedSet> {
  const top = await repoTop(projectRoot);
  if (!top) throw new Error('not a git repository');
  const diff = async (args: string[]): Promise<string[]> =>
    splitZ(await git(top, ['diff', '--name-only', '-z', '--diff-filter=ACMR', ...args]));
  let repoRel: string[] = [];
  if (staged) {
    repoRel = await diff(['--cached']);
  } else if (base === 'HEAD') {
    repoRel = await diff(['HEAD']);
    repoRel.push(...splitZ(await git(top, ['ls-files', '-z', '--others', '--exclude-standard'])));
  } else {
    // Shallow clones may lack a merge-base; fall back to a plain two-dot diff then.
    try { repoRel = await diff([`${base}...HEAD`]); } catch { repoRel = await diff([base, 'HEAD']); }
    try { repoRel.push(...(await diff(['HEAD']))); } catch { /* no commits yet */ }
    repoRel.push(...splitZ(await git(top, ['ls-files', '-z', '--others', '--exclude-standard'])));
  }
  const files = new Set<string>();
  for (const r of repoRel) {
    const rel = toProjectRel(top, projectRoot, r);
    if (rel && (staged || fs.existsSync(path.join(projectRoot, ...rel.split('/'))))) files.add(rel);
  }
  return { files: [...files].sort(), baseRef: staged ? 'HEAD' : base };
}

export interface BaseTree {
  /** Project root inside the checked-out base tree. */
  root: string;
  cleanup: () => Promise<void>;
}

/**
 * Export the active index into an isolated directory without changing the index
 * or working tree. Preserve GIT_INDEX_FILE: Git may supply an alternate index
 * to a pre-commit hook. Include unchanged tracked files for imports/config.
 */
export async function checkoutIndex(projectRoot: string): Promise<BaseTree> {
  const top = await repoTop(projectRoot);
  if (!top) throw new Error('not a git repository');
  // checkout-index skips unmerged entries; don't silently scan a partial tree.
  if (await git(top, ['ls-files', '--unmerged', '-z'])) throw new Error('Cannot scan an unmerged index.');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'deployready-index-'));
  try {
    const prefix = tmp.replace(/\\/g, '/') + '/';
    await git(top, ['checkout-index', '--all', '--ignore-skip-worktree-bits', `--prefix=${prefix}`]);
    const sub = path.relative(canon(top), canon(projectRoot));
    const root = sub ? path.join(tmp, sub) : tmp;
    return { root, cleanup: async () => { fs.rmSync(tmp, { recursive: true, force: true }); } };
  } catch (err) {
    fs.rmSync(tmp, { recursive: true, force: true });
    throw err;
  }
}

/** Check out `ref` into a temporary detached worktree; returns undefined when that is not possible. */
export async function checkoutBase(projectRoot: string, ref: string): Promise<BaseTree | undefined> {
  const top = await repoTop(projectRoot);
  if (!top) return undefined;
  let tmp: string | undefined;
  try {
    await git(top, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], { cleanEnv: true });
    // For a branch/ref, compare against the merge-base, as `base...HEAD` does.
    let rev = ref;
    if (ref !== 'HEAD') {
      try { rev = (await git(top, ['merge-base', ref, 'HEAD'], { cleanEnv: true })).trim() || ref; } catch { rev = ref; }
    }
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'deployready-base-'));
    const wt = path.join(tmp, 'tree');
    // GIT_INDEX_FILE (set inside hooks) must not leak in, or the checkout would clobber the real index.
    await git(top, ['worktree', 'add', '--detach', '--force', wt, rev], { cleanEnv: true });
    const sub = path.relative(top, projectRoot);
    const root = sub ? path.join(wt, sub) : wt;
    const dir = tmp;
    return {
      root,
      cleanup: async () => {
        try { await git(top, ['worktree', 'remove', '--force', wt], { cleanEnv: true }); } catch { /* ignore */ }
        try { await git(top, ['worktree', 'prune'], { cleanEnv: true }); } catch { /* ignore */ }
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
      },
    };
  } catch {
    if (tmp) { try { fs.rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ } }
    return undefined;
  }
}

/** Resolve the hooks directory, honouring `core.hooksPath` (relative values are relative to the repo top). */
export async function hooksDir(dir: string): Promise<{ dir: string; top: string } | undefined> {
  const top = await repoTop(dir);
  if (!top) return undefined;
  let configured = '';
  try { configured = (await git(top, ['config', '--get', 'core.hooksPath'])).trim(); } catch { /* unset */ }
  if (configured) {
    const expanded = configured.startsWith('~') ? path.join(os.homedir(), configured.slice(1)) : configured;
    return { dir: path.isAbsolute(expanded) ? expanded : path.resolve(top, expanded), top };
  }
  const p = (await git(top, ['rev-parse', '--git-path', 'hooks'])).trim();
  return { dir: path.isAbsolute(p) ? p : path.resolve(top, p), top };
}
