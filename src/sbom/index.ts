/** `deployready sbom`: a CycloneDX 1.5 SBOM from the lockfiles in a project. Offline and read-only. */
import * as fs from 'fs/promises';
import * as path from 'path';
import { buildBom } from './cyclonedx';
import { parsePackageLock, parsePnpmLock, parseRequirements, parseTomlPackages, parseYarnLock, type LockPackage } from './lockfiles';

const MAX_LOCK_BYTES = 64 * 1024 * 1024;

async function readIfFile(file: string): Promise<string | null> {
  try {
    const st = await fs.stat(file);
    if (!st.isFile() || st.size > MAX_LOCK_BYTES) return null;
    return await fs.readFile(file, 'utf8');
  } catch {
    return null;
  }
}

export interface SbomResult {
  bom: Record<string, unknown>;
  /** Lockfiles that contributed components. */
  sources: string[];
  /** Lockfiles found but not usable (and why), plus known gaps. */
  notes: string[];
}

export async function generateSbom(root: string, opts: { toolVersion: string; timestamp?: string }): Promise<SbomResult> {
  const abs = path.resolve(root);
  const sources: string[] = [];
  const notes: string[] = [];
  const pkgs: LockPackage[] = [];
  const add = (name: string, list: LockPackage[]): void => {
    if (list.length) { sources.push(name); pkgs.push(...list); } else notes.push(`${name}: found, but no packages could be read from it`);
  };

  let pj: { name?: string; version?: string; dependencies?: Record<string, string>; optionalDependencies?: Record<string, string> } = {};
  const pjText = await readIfFile(path.join(abs, 'package.json'));
  if (pjText) { try { pj = JSON.parse(pjText) ?? {}; } catch { notes.push('package.json: not valid JSON, metadata skipped'); } }

  const lock = await readIfFile(path.join(abs, 'package-lock.json'));
  if (lock !== null) add('package-lock.json', parsePackageLock(lock));
  const shrink = await readIfFile(path.join(abs, 'npm-shrinkwrap.json'));
  if (shrink !== null && lock === null) add('npm-shrinkwrap.json', parsePackageLock(shrink).map((p) => ({ ...p, source: 'npm-shrinkwrap.json' })));
  const pnpm = await readIfFile(path.join(abs, 'pnpm-lock.yaml'));
  if (pnpm !== null) {
    const list = parsePnpmLock(pnpm);
    add('pnpm-lock.yaml', list);
    if (list.some((p) => p.prod === undefined)) notes.push('pnpm-lock.yaml: some packages have no dev/prod information; they are listed as required');
  }
  const yarn = await readIfFile(path.join(abs, 'yarn.lock'));
  if (yarn !== null) {
    const direct = new Set<string>();
    for (const section of [pj.dependencies, pj.optionalDependencies]) for (const [n, r] of Object.entries(section ?? {})) direct.add(`${n}\u0000${r}`);
    add('yarn.lock', parseYarnLock(yarn, pjText ? direct : undefined));
  }
  const req = await readIfFile(path.join(abs, 'requirements.txt'));
  if (req !== null) add('requirements.txt', parseRequirements(req));
  const poetry = await readIfFile(path.join(abs, 'poetry.lock'));
  if (poetry !== null) add('poetry.lock', parseTomlPackages(poetry, 'poetry.lock'));
  const uv = await readIfFile(path.join(abs, 'uv.lock'));
  if (uv !== null) add('uv.lock', parseTomlPackages(uv, 'uv.lock'));

  const bom = buildBom(pkgs, {
    appName: typeof pj.name === 'string' && pj.name ? pj.name : path.basename(abs) || 'application',
    appVersion: typeof pj.version === 'string' ? pj.version : undefined,
    toolVersion: opts.toolVersion,
    timestamp: opts.timestamp,
  });
  return { bom, sources, notes };
}

export { buildBom, buildComponents, purlFor } from './cyclonedx';
export * from './lockfiles';
