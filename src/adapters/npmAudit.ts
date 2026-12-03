/**
 * npm / pnpm audit adapter. Runs `npm audit --json --omit=dev` (package-lock.json) or
 * `pnpm audit --json --prod` (pnpm-lock.yaml) and maps advisories to findings.
 * Contacts the package registry with dependency names and versions (no source code).
 */
import * as fs from 'fs';
import * as path from 'path';
import type { Finding, Severity } from '../types';
import type { EngineAdapter, EngineCoverage, EngineResult, EngineRunOptions } from './types';
import { execFailure, isObj, parseJson, runBinary, str } from './exec';
import { depSeverity, detectBinary, emptyCoverage, engineFinding, failure, result, withKeys } from './common';

const ID = 'npm-audit';
const SEV = new Set(['info', 'low', 'moderate', 'high', 'critical']);

interface Advisory { id: string; title: string; url?: string; severity: string; cwe?: string; range?: string }

/** Installed version of a package from package-lock.json (v2/v3 `packages` map). */
function lockedVersion(lock: unknown, name: string): string | undefined {
  if (!isObj(lock) || !isObj(lock.packages)) return undefined;
  const e = lock.packages[`node_modules/${name}`];
  return isObj(e) ? str(e.version) : undefined;
}

interface LockMeta { dev: boolean; osOnly?: string[] }
/** devDependency / platform-specific facts for a package, from the lockfile entry. */
function lockMeta(lock: unknown, name: string): LockMeta {
  if (!isObj(lock) || !isObj(lock.packages)) return { dev: false };
  const e = lock.packages[`node_modules/${name}`];
  if (!isObj(e)) return { dev: false };
  const os = Array.isArray(e.os) ? e.os.filter((x): x is string => typeof x === 'string' && !x.startsWith('!')) : [];
  return { dev: e.dev === true, ...(os.length && !os.includes(process.platform) ? { osOnly: os } : {}) };
}

/** Number of installed packages the lockfile lists (excluding the root project); undefined for lockfile v1. */
export function lockPackageCount(lock: unknown): number | undefined {
  if (!isObj(lock) || !isObj(lock.packages)) return undefined;
  return Object.keys(lock.packages).filter((k) => k !== '').length;
}

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'out', '.next', 'coverage', 'vendor', '.turbo', '.cache']);
/** Directories (relative, '' = root) holding a package-lock.json: the root and nested ones up to 3 levels (frontend/, backend/, apps/web/). */
export function findNpmLockDirs(root: string, max = 8): string[] {
  const out: string[] = [];
  const walk = (rel: string, depth: number): void => {
    if (out.length >= max) return;
    const abs = path.join(root, rel);
    if (fs.existsSync(path.join(abs, 'package-lock.json'))) out.push(rel);
    if (depth >= 3) return;
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(abs, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.isDirectory() && !SKIP_DIRS.has(e.name) && !e.name.startsWith('.')) walk(rel ? path.posix.join(rel, e.name) : e.name, depth + 1);
    }
  };
  walk('', 0);
  return out;
}

function fixText(fix: unknown): { fixed?: string; command: string } {
  if (isObj(fix) && str(fix.name) && str(fix.version)) {
    const major = fix.isSemVerMajor === true ? ' (breaking: semver-major)' : '';
    return { fixed: str(fix.version), command: `npm install ${str(fix.name)}@${str(fix.version)}${major}` };
  }
  return { command: 'Run `npm audit` for details; no automatic fix is available, so replace or patch the package.' };
}

function advisoriesOf(v: Record<string, unknown>): Advisory[] {
  const out: Advisory[] = [];
  for (const via of Array.isArray(v.via) ? v.via : []) {
    if (!isObj(via)) continue; // string = reached through another vulnerable package
    const title = str(via.title);
    const sev = str(via.severity);
    if (!title || !sev || !SEV.has(sev)) continue;
    const cwe = Array.isArray(via.cwe) ? via.cwe.find((c): c is string => typeof c === 'string' && /^CWE-\d+$/.test(c)) : undefined;
    const url = str(via.url);
    out.push({ id: String(via.source ?? url ?? title).slice(0, 80), title, url, severity: sev, cwe, range: str(via.range) });
  }
  return out;
}

type Vulns = Record<string, Record<string, unknown>>;

/** True when some vulnerable package reachable through `via` carries a real advisory. */
function reachesAdvisory(name: string, v: Vulns, seen = new Set<string>()): boolean {
  if (seen.has(name)) return false;
  seen.add(name);
  const e = v[name];
  if (!e) return false;
  if (advisoriesOf(e).length) return true;
  return (Array.isArray(e.via) ? e.via : []).some((x) => typeof x === 'string' && reachesAdvisory(x, v, seen));
}

/** Shortest chain from a direct dependency down to `name` (excluding `name`), following `effects` (who depends on it). */
function chainTo(name: string, v: Vulns): string[] {
  if (v[name]?.isDirect === true) return [];
  const prev = new Map<string, string>();
  const queue = [name];
  const seen = new Set([name]);
  while (queue.length) {
    const cur = queue.shift() as string;
    for (const up of Array.isArray(v[cur]?.effects) ? (v[cur]!.effects as unknown[]) : []) {
      if (typeof up !== 'string' || seen.has(up)) continue;
      seen.add(up); prev.set(up, cur);
      if (v[up]?.isDirect === true) {
        const out = [up];
        for (let n = cur; n !== name; n = prev.get(n) as string) out.push(n);
        return out; // direct dependency first, then the intermediate packages
      }
      queue.push(up);
    }
  }
  return [];
}

/**
 * One finding per (package, advisory), taken from the advisory objects in `via`. Packages whose `via`
 * holds only package names are "depends on a vulnerable package" records: they are not findings of their
 * own; the chain is attached to the advisory findings they lead to ("pulled in by ...").
 */
export function parseNpmAudit(stdout: string, lock: unknown, lockFile: string, coverage: EngineCoverage): Finding[] | undefined {
  const j = parseJson(stdout);
  if (!isObj(j)) { coverage.errors.push('npm audit: output was not valid JSON'); return undefined; }
  if (isObj(j.error)) { coverage.errors.push(`npm audit: ${str(j.error.summary) ?? str(j.error.code) ?? 'error'}`); return undefined; }
  if (!isObj(j.vulnerabilities)) { coverage.errors.push('npm audit: unexpected JSON shape (no "vulnerabilities")'); return undefined; }
  const vulns: Vulns = {};
  for (const [name, raw] of Object.entries(j.vulnerabilities)) if (isObj(raw)) vulns[name] = raw;
  const findings: Finding[] = [];
  for (const [name, raw] of Object.entries(vulns)) {
    const advs = advisoriesOf(raw);
    // A package affected only through a vulnerable dependency is context for that dependency's advisories.
    // Only when no advisory is reachable at all does it stay a finding (the report would otherwise lose it).
    if (!advs.length && reachesAdvisory(name, vulns)) continue;
    const installed = lockedVersion(lock, name);
    const meta = lockMeta(lock, name);
    const { fixed, command } = fixText(raw.fixAvailable);
    const tag = [meta.dev ? 'dev dependency' : '', meta.osOnly ? `${meta.osOnly.join('/')}-only` : ''].filter(Boolean).join(', ');
    const cap = (sev: Severity): Severity => (meta.dev || meta.osOnly ? 'info' : sev);
    const list: Advisory[] = advs.length
      ? advs
      : [{ id: `via-${name}`, title: `Depends on a vulnerable package`, severity: str(raw.severity) ?? 'low' }];
    const chain = raw.isDirect === true ? [] : chainTo(name, vulns);
    const direct = raw.isDirect === true ? 'direct dependency' : 'transitive dependency';
    const pulled = chain.length ? ` Pulled in by: ${chain.join(' > ')} > ${name}.` : '';
    const seenIds = new Set<string>();
    for (const a of list) {
      if (seenIds.has(a.id)) continue;
      seenIds.add(a.id);
      findings.push(withKeys(engineFinding(ID, {
        key: `${name}@${installed ?? '?'}:${a.id}`,
        rule: 'dependency-vulnerability',
        title: `${name}${installed ? `@${installed}` : ''}${tag ? ` [${tag}]` : ''}: ${a.title}`.slice(0, 200),
        severity: cap(depSeverity(a.severity)),
        description: `${name}${installed ? ` ${installed}` : ''} (${direct}${meta.dev ? ', devDependency: not shipped to production' : ''}${meta.osOnly ? `, only installed on ${meta.osOnly.join('/')}, not on this ${process.platform} machine` : ''}) has a known ${a.severity} advisory: ${a.title}.${a.range ? ` Affected range: ${a.range}.` : ''}${a.url ? ` Advisory: ${a.url}` : ''}${fixed ? ` Fixed in ${fixed}.` : ''}${pulled}`,
        recommendation: command,
        file: lockFile,
        cwe: a.cwe,
        owasp: 'A03:2025',
      }), [a.id, ...(a.url ? [a.url.split('/').pop() ?? ''] : [])].filter(Boolean)));
    }
  }
  return findings;
}

/** "N advisories in M packages" (+ how many more packages only depend on a vulnerable one). */
export function npmAuditSummary(findings: Finding[], totalVulnerablePackages?: number): string {
  const pkgs = new Set(findings.map((f) => f.title.split(':')[0]));
  const more = totalVulnerablePackages !== undefined && totalVulnerablePackages > pkgs.size ? `, ${totalVulnerablePackages - pkgs.size} more package(s) only depend on them` : '';
  return `${findings.length} advisories in ${pkgs.size} packages${more}`;
}

export const npmAuditAdapter: EngineAdapter = {
  id: ID,
  label: 'npm/pnpm audit (dependency advisories)',
  capabilities: ['dependencies'],
  networked: true,
  detect: () => detectBinary('npm'),
  applicable: (root) => findNpmLockDirs(root).length > 0 || fs.existsSync(path.join(root, 'package-lock.json')) || fs.existsSync(path.join(root, 'pnpm-lock.yaml')) || fs.existsSync(path.join(root, 'yarn.lock')),
  async run(root: string, opts: EngineRunOptions): Promise<EngineResult> {
    const started = Date.now();
    const coverage = emptyCoverage();
    const findings: Finding[] = [];
    let summary: string | undefined;
    const has = (f: string): boolean => fs.existsSync(path.join(root, f));

    if (has('yarn.lock') && !has('package-lock.json') && !has('pnpm-lock.yaml')) {
      coverage.skipped.push('yarn.lock: yarn audit is not supported; use OSV-Scanner (osv-scanner) to cover yarn lockfiles');
      return result([], coverage, started);
    }
    const lockDirs = findNpmLockDirs(root);
    const npm = lockDirs.length ? (await detectBinary('npm')).path : undefined;
    let totalAdv = 0;
    const pkgSet = new Set<string>();
    for (const dir of lockDirs) {
      const lockRel = dir ? `${dir}/package-lock.json` : 'package-lock.json';
      if (!npm) { coverage.errors.push(`${lockRel}: npm is not installed`); continue; }
      const cwd = path.join(root, dir);
      let lock: unknown;
      try { lock = JSON.parse(fs.readFileSync(path.join(cwd, 'package-lock.json'), 'utf8')); } catch { /* version lookup is best effort */ }
      let declared = 0;
      try {
        const pj = JSON.parse(fs.readFileSync(path.join(cwd, 'package.json'), 'utf8')) as Record<string, unknown>;
        declared = Object.keys(isObj(pj.dependencies) ? pj.dependencies : {}).length + Object.keys(isObj(pj.devDependencies) ? pj.devDependencies : {}).length;
      } catch { /* no package.json next to the lockfile */ }
      if (declared > 0 && lockPackageCount(lock) === 0) {
        coverage.errors.push(`${lockRel}: the lockfile lists 0 packages although package.json declares ${declared}; nothing was audited (empty or out-of-sync lockfile, run npm install)`);
        continue;
      }
      const r = await runBinary(npm, ['audit', '--json'], { cwd, timeoutMs: opts.timeoutMs });
      const fail = execFailure(r, `npm audit (${lockRel})`);
      if (fail) { coverage.errors.push(fail); continue; }
      const parsed = parseNpmAudit(r.stdout, lock, lockRel, coverage);
      if (!parsed) continue;
      const vj = parseJson(r.stdout);
      const meta = isObj(vj) && isObj(vj.metadata) && isObj(vj.metadata.dependencies) ? vj.metadata.dependencies : undefined;
      if (declared > 0 && meta && meta.total === 0) {
        coverage.errors.push(`${lockRel}: npm audit ran on 0 packages although package.json declares ${declared}; the dependencies were NOT checked`);
        continue;
      }
      findings.push(...parsed);
      coverage.checked.push(`${lockRel} (all dependencies, devDependencies marked)`);
      for (const f of parsed) pkgSet.add(`${lockRel}:${f.title.split(':')[0]}`);
      totalAdv += parsed.length;
    }
    if (lockDirs.length) summary = `${totalAdv} advisories in ${pkgSet.size} packages across ${coverage.checked.length} lockfile(s)`;
    if (has('pnpm-lock.yaml')) {
      const pnpm = (await detectBinary('pnpm')).path;
      if (!pnpm) coverage.skipped.push('pnpm-lock.yaml: pnpm is not installed');
      else {
        const r = await runBinary(pnpm, ['audit', '--json', '--prod'], { cwd: root, timeoutMs: opts.timeoutMs });
        const fail = execFailure(r, 'pnpm audit');
        if (fail) coverage.errors.push(fail);
        else {
          const parsed = parsePnpmAudit(r.stdout, coverage);
          if (parsed) {
            findings.push(...parsed); coverage.checked.push('pnpm-lock.yaml (production dependencies)');
            summary = npmAuditSummary(parsed);
          }
        }
      }
    }
    if (!coverage.checked.length && !coverage.errors.length && !coverage.skipped.length) coverage.skipped.push('no supported lockfile');
    const r = result(findings, coverage, started);
    if (summary) r.summary = summary;
    return r;
  },
};

/** pnpm audit --json: { advisories: { id: { module_name, severity, title, url, cves, cwe, findings:[{version}], patched_versions } } } */
export function parsePnpmAudit(stdout: string, coverage: EngineCoverage): Finding[] | undefined {
  const j = parseJson(stdout);
  if (!isObj(j)) { coverage.errors.push('pnpm audit: output was not valid JSON'); return undefined; }
  if (isObj(j.error)) { coverage.errors.push(`pnpm audit: ${str(j.error.message) ?? str(j.error.code) ?? 'error'}`); return undefined; }
  if (!isObj(j.advisories)) { coverage.errors.push('pnpm audit: unexpected JSON shape (no "advisories")'); return undefined; }
  const out: Finding[] = [];
  for (const [id, raw] of Object.entries(j.advisories)) {
    if (!isObj(raw)) continue;
    const name = str(raw.module_name), title = str(raw.title), sev = str(raw.severity);
    if (!name || !title || !sev) continue;
    const versions = Array.isArray(raw.findings) ? raw.findings.flatMap((f) => (isObj(f) && str(f.version) ? [str(f.version) as string] : [])) : [];
    const patched = str(raw.patched_versions);
    const cwe = typeof raw.cwe === 'string' && /^CWE-\d+$/.test(raw.cwe) ? raw.cwe : undefined;
    const cves = Array.isArray(raw.cves) ? raw.cves.filter((c): c is string => typeof c === 'string') : [];
    out.push(withKeys(engineFinding('npm-audit', {
      key: `pnpm:${name}:${id}`,
      rule: 'dependency-vulnerability',
      title: `${name}${versions[0] ? `@${versions[0]}` : ''}: ${title}`.slice(0, 200),
      severity: depSeverity(sev),
      description: `${name}${versions.length ? ` ${versions.join(', ')}` : ''} has a known ${sev} advisory: ${title}.${str(raw.url) ? ` Advisory: ${str(raw.url)}` : ''}${patched ? ` Patched in ${patched}.` : ''}`,
      recommendation: patched ? `Upgrade ${name} to ${patched} (pnpm update ${name}).` : `No patched version is listed; replace or patch ${name}.`,
      file: 'pnpm-lock.yaml',
      cwe,
      owasp: 'A03:2025',
    }), [id, ...cves, ...(str(raw.url) ? [(str(raw.url) as string).split('/').pop() ?? ''] : [])].filter(Boolean)));
  }
  return out;
}

export { failure };
