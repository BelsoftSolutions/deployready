/**
 * Recursively find source files within a project, confined to the project root.
 *
 * Safety: the walker resolves the real root and refuses to follow paths that
 * escape it (symlink / traversal protection), skips heavy/irrelevant dirs, and
 * enforces a per-file size cap so a huge file can't blow up memory or feed a
 * ReDoS-prone scanner.
 */
import * as fs from 'fs/promises';
import * as path from 'path';
import { isIgnored, parseGitignore, type IgnoreRule, type IgnoreScope } from './GitIgnore';
import { toLf } from './lineEndings';

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  'out',
  'coverage',
  'vendor',
  '__pycache__',
  '.venv',
  'venv',
  '.cache',
  // Build / deploy caches with bundled copies of the app (Firebase Hosting, Vercel, Netlify, SvelteKit, Nuxt, Turbo).
  '.firebase',
  '.vercel',
  '.netlify',
  '.svelte-kit',
  '.nuxt',
  '.output',
  '.turbo',
  // Bolt.new metadata, including supabase_discarded_migrations/ (migrations the user threw away).
  '.bolt',
]);

const WORKFLOW_EXTS = new Set(['.yml', '.yaml']);

const SOURCE_EXTS = new Set(['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.py', '.php', '.sql']);

/** Config-like files we want to inspect even though they aren't "source". */
const EXTRA_FILES = new Set([
  '.gitignore', // needed so the env-not-ignored check can see ignore rules
  'package.json',
  'requirements.txt',
  'composer.json',
  'Dockerfile',
  'next.config.js',
  'next.config.mjs',
]);

/**
 * Config / key files that commonly hold credentials. They are kept apart from `files`
 * (source scanners never see them) and get secret detection only.
 */
const SECRET_FILE_EXTS = new Set(['.tf', '.json', '.yml', '.yaml', '.toml', '.ini', '.cfg', '.conf', '.properties', '.pem', '.key', '.p8', '.ppk', '.http', '.tfvars']);
const SECRET_FILE_NAMES = new Set(['id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', 'deploy_key', '.npmrc', '.pypirc', '.netrc', '.git-credentials', '.dockercfg', 'credentials']);
const NOT_SECRET_FILES = /^(?:package-lock\.json|npm-shrinkwrap\.json|composer\.lock|tsconfig(?:\.[\w-]+)?\.json|jsconfig\.json|\.eslintrc(?:\.json)?|renovate\.json|.*\.min\.json|.*\.map)$/i;
const MAX_SECRET_FILE_BYTES = 512 * 1024;

/** Dockerfile variants (`Dockerfile.dev`, `app.dockerfile`, `Containerfile`): scanned as source, but .gitignore still applies. */
const DOCKERFILE_VARIANT = /^(?:dockerfile\.(?!(?:md|txt|rst)$)[\w.-]+|[\w.-]+\.dockerfile|containerfile(?:\.[\w.-]+)?)$/i;

/** True for config / key files that get secret-only scanning. */
export function isSecretFileName(name: string): boolean {
  if (NOT_SECRET_FILES.test(name)) return false;
  return SECRET_FILE_NAMES.has(name) || SECRET_FILE_EXTS.has(path.extname(name).toLowerCase());
}

const ENV_TEMPLATES = new Set(['.env.example', '.env.sample', '.env.template']);

/** `.env` or any `.env.<suffix>` (staging, development, local, ...). */
export function isEnvFile(name: string): boolean {
  // An encrypted env (dotenvx / sops / gpg / age) is meant to be committed and holds no readable secret.
  if (/\.(?:encrypted|enc|gpg|age|asc|sops|vault)$/i.test(name)) return false;
  return name === '.env' || name.startsWith('.env.');
}

/** Committed-by-design placeholder env files; not secrets, never reported as committed. */
export function isEnvTemplate(name: string): boolean {
  return ENV_TEMPLATES.has(name);
}

const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MB — skip larger (generated/minified) files
const MAX_FILES = 20000; // cap for very large monorepos; keeps the scan bounded

export interface WalkedFile {
  /** Absolute path on disk. */
  absPath: string;
  /** Path relative to the scanned root (used in all reporting). */
  relPath: string;
  size: number;
}

const SPEC_FILE = /^(openapi|swagger)\.(json|ya?ml)$/i;

/** `openapi.{json,yaml,yml}` / `swagger.{json,yaml,yml}`: the project's own API description. */
export function isSpecFileName(name: string): boolean {
  return SPEC_FILE.test(name);
}

export interface WalkResult {
  files: WalkedFile[];
  /** OpenAPI/Swagger files (kept apart from `files` so source scanners never see them). */
  specFiles: WalkedFile[];
  /** Spec files seen but not readable (e.g. over the size cap), with the reason. */
  skippedSpecs: { relPath: string; reason: string }[];
  /** Files and directories skipped because a .gitignore rule matched them. */
  ignoredCount: number;
  /** Files and directories skipped because an `exclude` glob matched them (never read, never stat'ed). */
  excludedCount: number;
  /** Config / key files (JSON, YAML, TOML, PEM, …) that get secret detection only. */
  secretFiles: WalkedFile[];
}

/** Exclusion rules per walk (kept off the public result shape). */
const EXCLUDES = new WeakMap<WalkResult, IgnoreScope[]>();

export class FileWalker {
  /** Extra exclude globs for the next walks (the CLI's repeatable `--exclude`); `.deployready.json` `exclude` is read per root. */
  private static extraExcludes: string[] = [];
  /** Paths excluded by the most recent walk (the static scan reads it for the coverage reason). */
  static lastExcludedCount = 0;

  /** Set the extra exclude globs (replaces the previous list; pass [] to clear). */
  static setExtraExcludes(globs: string[] | undefined): void {
    FileWalker.extraExcludes = (globs ?? []).filter((g) => typeof g === 'string' && g.trim() !== '').map((g) => g.trim());
  }

  /** `exclude` from `.deployready.json` at the project root: an array of gitignore-style globs. */
  private static async readConfigExcludes(realRoot: string): Promise<string[]> {
    try {
      const file = path.join(realRoot, '.deployready.json');
      const st = await fs.stat(file);
      if (!st.isFile() || st.size > MAX_FILE_BYTES) return [];
      const json = JSON.parse(await fs.readFile(file, 'utf8')) as { exclude?: unknown };
      return Array.isArray(json?.exclude) ? json.exclude.filter((g): g is string => typeof g === 'string' && g.trim() !== '').map((g) => g.trim()) : [];
    } catch {
      return [];
    }
  }

  /**
   * Matcher for the same `exclude` globs the walker applies to `root` (config file + --exclude), for scanners that
   * walk the tree themselves: `(relPath, isDir) => true` means the path must not be opened.
   */
  static async excludeMatcher(root: string): Promise<(relPath: string, isDir: boolean) => boolean> {
    const globs = [...(await FileWalker.readConfigExcludes(root)), ...FileWalker.extraExcludes];
    const rules = globs.length ? parseGitignore(globs.join('\n')) : [];
    if (!rules.length) return () => false;
    const scopes: IgnoreScope[] = [{ base: '', rules }];
    return (relPath, isDir) => isIgnored(scopes, relPath, isDir);
  }

  /**
   * Walk `root` and return source + relevant config files.
   * @throws if the path does not exist or is not a directory.
   */
  static async walk(root: string): Promise<WalkedFile[]> {
    return (await FileWalker.walkWithStats(root)).files;
  }

  /** Like `walk`, also reporting how many paths were skipped because of .gitignore rules. */
  static async walkWithStats(root: string): Promise<WalkResult> {
    const realRoot = await FileWalker.resolveRoot(root);
    const result: WalkResult = { files: [], specFiles: [], skippedSpecs: [], ignoredCount: 0, excludedCount: 0, secretFiles: [] };
    const globs = [...(await FileWalker.readConfigExcludes(realRoot)), ...FileWalker.extraExcludes];
    const rules = globs.length ? parseGitignore(globs.join('\n')) : [];
    if (rules.length) EXCLUDES.set(result, [{ base: '', rules }]);
    await FileWalker.walkDir(realRoot, '', realRoot, result, []);
    FileWalker.lastExcludedCount = result.excludedCount;
    return result;
  }

  /** Resolve `root` to its real directory path, with one-line errors fit to print as-is. */
  static async resolveRoot(root: string): Promise<string> {
    let realRoot: string;
    try {
      realRoot = await fs.realpath(path.resolve(root));
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT' || code === 'ENOTDIR') throw new Error(`Path not found: ${root}`);
      throw new Error(`Cannot access path: ${root}${code ? ` (${code})` : ''}`);
    }
    let isDir = false;
    try {
      isDir = (await fs.stat(realRoot)).isDirectory();
    } catch {
      throw new Error(`Cannot access path: ${root}`);
    }
    if (!isDir) throw new Error(`Not a directory: ${root}`);
    return realRoot;
  }

  private static async walkDir(
    dir: string,
    relDir: string,
    realRoot: string,
    result: WalkResult,
    parentScopes: IgnoreScope[],
  ): Promise<void> {
    const out = result.files;
    if (out.length >= MAX_FILES) return;

    let entries: import('fs').Dirent[];
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return; // Unreadable dir (permissions) — skip silently.
    }

    let scopes = parentScopes;
    if (entries.some((e) => e.name === '.gitignore' && e.isFile())) {
      const rules = await FileWalker.readIgnoreRules(path.join(dir, '.gitignore'));
      if (rules.length > 0) scopes = [...parentScopes, { base: relDir, rules }];
    }

    for (const entry of entries) {
      if (out.length >= MAX_FILES) return;
      const abs = path.join(dir, entry.name);
      const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;

      // Explicit user excludes come first: an excluded path is counted and never opened, stat'ed or read.
      const excludes = EXCLUDES.get(result);
      if (excludes && (entry.isDirectory() || entry.isFile()) && isIgnored(excludes, relPath, entry.isDirectory())) {
        result.excludedCount++;
        continue;
      }

      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        // DeployReady's own fix backups: copies of source that must never be scanned twice.
        if (relPath === '.deployready') continue;
        if (entry.name.startsWith('.git') && relPath !== '.github') continue;
        if (relDir === '.github' && entry.name !== 'workflows') continue;
        if (relDir === '.github/workflows') continue;
        if (relPath !== '.github' && relPath !== '.github/workflows' && isIgnored(scopes, relPath, true)) {
          result.ignoredCount++;
          continue;
        }
        await FileWalker.walkDir(abs, relPath, realRoot, result, scopes);
        continue;
      }

      if (!entry.isFile()) continue; // skip sockets, devices, etc.

      if (relDir === '.github') continue;
      const ext = path.extname(entry.name).toLowerCase();
      const inWorkflows = relDir === '.github/workflows';
      if (!inWorkflows && isSpecFileName(entry.name)) {
        await FileWalker.collectSpec(abs, relPath, realRoot, scopes, result);
        continue;
      }
      let protectedFromIgnore = inWorkflows;
      if (inWorkflows) {
        if (!WORKFLOW_EXTS.has(ext)) continue;
      } else {
        const isSource = SOURCE_EXTS.has(ext) || DOCKERFILE_VARIANT.test(entry.name);
        const isExtra = EXTRA_FILES.has(entry.name) || isEnvFile(entry.name);
        if (!isSource && !isExtra) {
          if (isSecretFileName(entry.name)) await FileWalker.collectSecretFile(abs, relPath, realRoot, scopes, result);
          continue;
        }
        protectedFromIgnore = isExtra;
      }

      if (!protectedFromIgnore && isIgnored(scopes, relPath, false)) {
        result.ignoredCount++;
        continue;
      }

      try {
        // Confinement check: ensure the resolved real path stays under root.
        const real = await fs.realpath(abs);
        const rel = path.relative(realRoot, real);
        if (rel.startsWith('..') || path.isAbsolute(rel)) continue;

        const st = await fs.stat(real);
        if (st.size > MAX_FILE_BYTES) continue;

        out.push({ absPath: real, relPath: rel.split(path.sep).join('/'), size: st.size });
      } catch {
        continue;
      }
    }
  }

  private static async collectSpec(
    abs: string,
    relPath: string,
    realRoot: string,
    scopes: IgnoreScope[],
    result: WalkResult,
  ): Promise<void> {
    if (isIgnored(scopes, relPath, false)) {
      result.ignoredCount++;
      return;
    }
    try {
      const real = await fs.realpath(abs);
      const rel = path.relative(realRoot, real);
      if (rel.startsWith('..') || path.isAbsolute(rel)) return;
      const size = (await fs.stat(real)).size;
      const relOut = rel.split(path.sep).join('/');
      if (size > MAX_FILE_BYTES) {
        result.skippedSpecs.push({ relPath: relOut, reason: 'larger than 2 MB' });
        return;
      }
      result.specFiles.push({ absPath: real, relPath: relOut, size });
    } catch {
      return;
    }
  }

  private static async collectSecretFile(
    abs: string,
    relPath: string,
    realRoot: string,
    scopes: IgnoreScope[],
    result: WalkResult,
  ): Promise<void> {
    if (result.secretFiles.length >= MAX_FILES) return;
    if (isIgnored(scopes, relPath, false)) {
      result.ignoredCount++;
      return;
    }
    try {
      const real = await fs.realpath(abs);
      const rel = path.relative(realRoot, real);
      if (rel.startsWith('..') || path.isAbsolute(rel)) return;
      const size = (await fs.stat(real)).size;
      if (size > MAX_SECRET_FILE_BYTES) return;
      result.secretFiles.push({ absPath: real, relPath: rel.split(path.sep).join('/'), size });
    } catch {
      return;
    }
  }

  private static async readIgnoreRules(file: string): Promise<IgnoreRule[]> {
    try {
      const st = await fs.stat(file);
      if (st.size > MAX_FILE_BYTES) return [];
      return parseGitignore(await fs.readFile(file, 'utf8'));
    } catch {
      return [];
    }
  }

  /** Safely read a walked file's contents as UTF-8. */
  static async read(file: WalkedFile): Promise<string> {
    return toLf(await fs.readFile(file.absPath, 'utf8'));
  }
}
