/**
 * Module resolution for the cross-file flow check (0.7.1): relative specifiers, directory index files and the
 * `compilerOptions.paths` / `baseUrl` of the project's root tsconfig.json / jsconfig.json. Bare packages never resolve
 * (no summary is built for node_modules code). Pure: works on the set of known project paths, never touches the disk.
 */
import * as path from 'path';

const EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'];
/** TypeScript style `import './a.js'` that really means `a.ts`. */
const JS_TO_TS: Record<string, string[]> = { '.js': ['.ts', '.tsx'], '.jsx': ['.tsx'], '.mjs': ['.mts'], '.cjs': ['.cts'] };

export interface PathAlias {
  prefix: string;
  suffix: string;
  /** false for an exact (no `*`) pattern. */
  wildcard: boolean;
  targets: string[];
}

export interface ResolverConfig {
  /** Directory (repo-relative, no trailing slash, '' for the root) that `paths` targets resolve against. */
  baseDir: string;
  /** `compilerOptions.baseUrl` as a repo-relative directory, or null when unset. */
  baseUrl: string | null;
  aliases: PathAlias[];
}

/** Remove // and /* *\/ comments (outside strings) and trailing commas so a tsconfig.json can go through JSON.parse. */
export function stripJsonc(text: string): string {
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i]!;
    if (ch === '"') {
      let j = i + 1;
      while (j < n && text[j] !== '"') j += text[j] === '\\' ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (ch === '/' && text[i + 1] === '/') {
      while (i < n && text[i] !== '\n') i++;
    } else if (ch === '/' && text[i + 1] === '*') {
      i += 2;
      while (i < n && !(text[i] === '*' && text[i + 1] === '/')) i++;
      i += 2;
    } else {
      out += ch;
      i++;
    }
  }
  return out.replace(/,(\s*[}\]])/g, '$1');
}

/** Parse the `paths` / `baseUrl` of a tsconfig.json or jsconfig.json (at the project root). Never throws. */
export function parseResolverConfig(text: string | undefined): ResolverConfig | null {
  if (!text) return null;
  try {
    const json = JSON.parse(stripJsonc(text.replace(/^﻿/, ''))) as { compilerOptions?: { baseUrl?: unknown; paths?: unknown } };
    const co = json?.compilerOptions;
    if (!co || typeof co !== 'object') return null;
    const baseUrl = typeof co.baseUrl === 'string' ? cleanDir(co.baseUrl) : null;
    const aliases: PathAlias[] = [];
    if (co.paths && typeof co.paths === 'object') {
      for (const [pattern, targets] of Object.entries(co.paths as Record<string, unknown>)) {
        if (!Array.isArray(targets)) continue;
        const list = targets.filter((t): t is string => typeof t === 'string');
        const star = pattern.indexOf('*');
        aliases.push(star === -1 ? { prefix: pattern, suffix: '', wildcard: false, targets: list } : { prefix: pattern.slice(0, star), suffix: pattern.slice(star + 1), wildcard: true, targets: list });
      }
    }
    if (baseUrl === null && aliases.length === 0) return null;
    return { baseDir: baseUrl ?? '', baseUrl, aliases };
  } catch {
    return null;
  }
}

function cleanDir(d: string): string {
  const n = path.posix.normalize(d.replace(/\\/g, '/'));
  return n === '.' || n === './' ? '' : n.replace(/^\.\//, '').replace(/\/$/, '');
}

export interface Resolver {
  /** Repo-relative path of the project file `spec` points to from `fromFile`, or null (bare package / not found). */
  resolve(fromFile: string, spec: string): string | null;
}

export function createResolver(known: ReadonlySet<string> | ReadonlyMap<string, unknown>, config: ResolverConfig | null = null): Resolver {
  const has = (p: string): boolean => known.has(p);
  const tryPath = (target: string): string | null => {
    const t = path.posix.normalize(target).replace(/^\.\//, '');
    if (t.startsWith('../')) return null;
    const ext = path.posix.extname(t);
    if (ext && has(t) && EXTS.includes(ext)) return t;
    for (const e of JS_TO_TS[ext] ?? []) {
      const c = t.slice(0, -ext.length) + e;
      if (has(c)) return c;
    }
    for (const e of EXTS) if (has(t + e)) return t + e;
    for (const e of EXTS) if (has(`${t}/index${e}`)) return `${t}/index${e}`;
    return null;
  };
  return {
    resolve(fromFile: string, spec: string): string | null {
      if (!spec) return null;
      if (spec.startsWith('.')) {
        const base = path.posix.dirname(fromFile.replace(/\\/g, '/'));
        return tryPath(path.posix.join(base, spec));
      }
      if (/^[a-z][a-z0-9+.-]*:/i.test(spec)) return null; // node:fs, https://...
      if (config) {
        for (const a of config.aliases) {
          let captured: string | null = null;
          if (a.wildcard) {
            if (spec.length >= a.prefix.length + a.suffix.length && spec.startsWith(a.prefix) && spec.endsWith(a.suffix)) captured = spec.slice(a.prefix.length, spec.length - a.suffix.length);
          } else if (spec === a.prefix) captured = '';
          if (captured === null) continue;
          for (const t of a.targets) {
            const hit = tryPath(path.posix.join(config.baseDir, a.wildcard ? t.replace('*', captured) : t));
            if (hit) return hit;
          }
        }
        if (config.baseUrl !== null) {
          const hit = tryPath(path.posix.join(config.baseUrl, spec));
          if (hit) return hit;
        }
      }
      return null;
    },
  };
}
