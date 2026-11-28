/**
 * Offline lockfile readers for the SBOM. Each reader returns the packages a lockfile pins; they never
 * run a package manager and never touch the network. Parsers are tolerant: malformed input yields [].
 */
import { parseYaml, YamlFlow, type YamlMap, type YamlValue } from '../parser/miniYaml';

export type Ecosystem = 'npm' | 'pypi';

export interface LockPackage {
  ecosystem: Ecosystem;
  name: string;
  version: string;
  /** false = dev-only / optional; true = needed in production; undefined = the lockfile cannot say. */
  prod?: boolean;
  /** `sha512-...` style SRI string, when the lockfile records one. */
  integrity?: string;
  source: string;
}

const isMap = (v: YamlValue | undefined): v is YamlMap => typeof v === 'object' && v !== null && !Array.isArray(v) && !(v instanceof YamlFlow);
const asStr = (v: unknown): string | undefined => (typeof v === 'string' && v ? v : undefined);

// ---- npm: package-lock.json ----------------------------------------------------------------

export function parsePackageLock(text: string): LockPackage[] {
  let j: unknown;
  try { j = JSON.parse(text); } catch { return []; }
  if (typeof j !== 'object' || j === null) return [];
  const lock = j as Record<string, unknown>;
  const out: LockPackage[] = [];
  const packages = lock.packages;
  if (packages && typeof packages === 'object') {
    for (const [key, raw] of Object.entries(packages as Record<string, unknown>)) {
      if (key === '' || !raw || typeof raw !== 'object') continue;
      const p = raw as Record<string, unknown>;
      if (p.link === true) continue;
      const idx = key.lastIndexOf('node_modules/');
      if (idx < 0) continue; // workspace sources, not installed packages
      const name = asStr(p.name) && !key.includes('node_modules/') ? (p.name as string) : key.slice(idx + 'node_modules/'.length);
      const version = asStr(p.version);
      if (!version) continue;
      out.push({ ecosystem: 'npm', name, version, prod: !(p.dev === true || p.optional === true || p.devOptional === true), integrity: asStr(p.integrity), source: 'package-lock.json' });
    }
    return out;
  }
  // lockfileVersion 1: nested `dependencies`.
  const walk = (deps: unknown): void => {
    if (!deps || typeof deps !== 'object') return;
    for (const [name, raw] of Object.entries(deps as Record<string, unknown>)) {
      if (!raw || typeof raw !== 'object') continue;
      const d = raw as Record<string, unknown>;
      const version = asStr(d.version);
      if (version && /^\d/.test(version)) out.push({ ecosystem: 'npm', name, version, prod: !(d.dev === true || d.optional === true), integrity: asStr(d.integrity), source: 'package-lock.json' });
      walk(d.dependencies);
    }
  };
  walk(lock.dependencies);
  return out;
}

// ---- npm: pnpm-lock.yaml -------------------------------------------------------------------

/** `/@scope/name@1.2.3(peer@1)`, `name@1.2.3`, or the v5 `/name/1.2.3_peer` shape → name + version. */
export function splitPnpmKey(raw: string): { name: string; version: string } | null {
  const k = raw.replace(/^['"]|['"]$/g, '').replace(/^\//, '').replace(/\(.*$/, '');
  // v5: `name/1.2.3` or `@scope/name/1.2.3_peer@1`
  const v5 = /^(@[^/@]+\/[^/@]+|[^/@]+)\/(\d[^/_]*)(?:_.*)?$/.exec(k);
  if (v5) return { name: v5[1]!, version: v5[2]! };
  const at = k.lastIndexOf('@');
  if (at > 0) {
    const version = k.slice(at + 1);
    return /^\d/.test(version) ? { name: k.slice(0, at), version } : null;
  }
  return null;
}

/** pnpm 10+ can write several YAML documents (e.g. an environment lockfile first); read each one. */
export function parsePnpmLock(text: string): LockPackage[] {
  return text.split(/^---[ \t]*$/m).filter((d) => d.trim()).flatMap(parsePnpmDoc);
}

function parsePnpmDoc(text: string): LockPackage[] {
  let doc: YamlValue;
  try { doc = parseYaml(text); } catch { return []; }
  if (!isMap(doc)) return [];
  const packages = doc.packages;
  if (!isMap(packages)) return [];
  const out: LockPackage[] = [];
  const snapshots = isMap(doc.snapshots) ? doc.snapshots : undefined;
  // v9 has no `dev` flag in `packages`: derive production reachability from importers + snapshots.
  const reach = snapshots ? prodReach(doc, snapshots) : undefined;
  for (const [key, val] of Object.entries(packages)) {
    const id = splitPnpmKey(key);
    if (!id) continue;
    const entry = isMap(val) ? val : {};
    const res = isMap(entry.resolution) ? entry.resolution : undefined;
    const integrity = res && typeof res.integrity === 'string' ? res.integrity : flowIntegrity(entry.resolution);
    let prod: boolean | undefined;
    if (typeof entry.dev === 'string') prod = entry.dev !== 'true';
    else if (reach) prod = reach.has(`${id.name}@${id.version}`);
    out.push({ ecosystem: 'npm', name: id.name, version: id.version, prod, integrity, source: 'pnpm-lock.yaml' });
  }
  return out;
}

function flowIntegrity(v: YamlValue | undefined): string | undefined {
  return v instanceof YamlFlow ? /integrity:\s*([\w+/=.-]+)/.exec(v.raw)?.[1] : undefined;
}

/** Names@versions reachable from the root importer's production dependencies (pnpm v9 snapshots). */
function prodReach(doc: YamlMap, snapshots: YamlMap): Set<string> {
  const seen = new Set<string>();
  const importers = isMap(doc.importers) ? doc.importers : undefined;
  const roots: YamlMap[] = importers ? Object.values(importers).filter(isMap) : [doc];
  const queue: string[] = [];
  const add = (name: string, ver: string): void => {
    const id = `${name}@${ver.replace(/\(.*$/, '')}`;
    if (!seen.has(id)) { seen.add(id); queue.push(`${name}@${ver}`); }
  };
  for (const r of roots) {
    for (const section of ['dependencies', 'optionalDependencies']) {
      const deps = r[section];
      if (!isMap(deps)) continue;
      for (const [name, v] of Object.entries(deps)) {
        const ver = isMap(v) ? asStr(v.version) : asStr(v);
        if (ver && /^\d/.test(ver)) add(name, ver);
      }
    }
  }
  while (queue.length) {
    const snap = snapshots[queue.pop()!];
    if (!isMap(snap)) continue;
    for (const section of ['dependencies', 'optionalDependencies']) {
      const deps = snap[section];
      if (!isMap(deps)) continue;
      for (const [name, v] of Object.entries(deps)) if (typeof v === 'string' && /^\d/.test(v)) add(name, v);
    }
  }
  return seen;
}

// ---- npm: yarn.lock (v1 and berry) ---------------------------------------------------------

export function parseYarnLock(text: string, directProd?: Set<string>): LockPackage[] {
  interface Block { specs: string[]; name: string; version: string; deps: Array<[string, string]>; integrity?: string }
  const blocks: Block[] = [];
  let cur: Block | null = null;
  let inDeps = false;
  for (const raw of text.replace(/\r/g, '').split('\n')) {
    if (!raw.trim() || raw.trim().startsWith('#')) continue;
    if (!/^\s/.test(raw)) {
      cur = null; inDeps = false;
      if (!raw.endsWith(':') || raw.startsWith('__metadata')) continue;
      const specs = raw.slice(0, -1).split(',').map((s) => s.trim().replace(/^["']|["']$/g, '')).filter(Boolean);
      if (!specs.length || specs.some((s) => s.includes('@workspace:'))) continue;
      const first = specs[0]!;
      const at = first.indexOf('@', 1);
      if (at < 0) continue;
      cur = { specs, name: first.slice(0, at), version: '', deps: [] };
      blocks.push(cur);
      continue;
    }
    if (!cur) continue;
    const ind = raw.length - raw.trimStart().length;
    const t = raw.trim();
    if (ind === 2) {
      inDeps = /^(?:dependencies|optionalDependencies):$/.test(t);
      const v = /^version:?\s+"?([^"\s]+)"?$/.exec(t);
      if (v) cur.version = v[1]!;
      const i = /^(?:integrity|checksum):?\s+"?([^"\s]+)"?$/.exec(t);
      if (i && /^sha\d+-/.test(i[1]!)) cur.integrity = i[1];
    } else if (ind >= 4 && inDeps) {
      const m = /^"?([^"\s:]+)"?:?\s+"?([^"]*?)"?$/.exec(t);
      if (m) cur.deps.push([m[1]!, m[2]!]);
    }
  }
  const good = blocks.filter((b) => b.version);
  let prod: Set<Block> | undefined;
  if (directProd) {
    const bySpec = new Map<string, Block>();
    for (const b of good) for (const s of b.specs) bySpec.set(s, b);
    const find = (n: string, r: string): Block | undefined => bySpec.get(`${n}@${r}`) ?? bySpec.get(`${n}@npm:${r}`);
    prod = new Set();
    const stack: Block[] = [];
    for (const key of directProd) {
      const [n, r] = key.split('\u0000') as [string, string];
      const b = find(n, r);
      if (b && !prod.has(b)) { prod.add(b); stack.push(b); }
    }
    while (stack.length) for (const [n, r] of stack.pop()!.deps) {
      const b = find(n, r);
      if (b && !prod.has(b)) { prod.add(b); stack.push(b); }
    }
  }
  return good.map((b) => ({ ecosystem: 'npm' as const, name: b.name, version: b.version, prod: prod ? prod.has(b) : undefined, integrity: b.integrity, source: 'yarn.lock' }));
}

// ---- python --------------------------------------------------------------------------------

/** PEP 503 normalization, as the purl spec requires for pypi names. */
export const normalizePypi = (n: string): string => n.toLowerCase().replace(/[-_.]+/g, '-');

/** Only exact `==` pins (and `===`). Ranges, VCS/URL requirements and includes are skipped, never guessed. */
export function parseRequirements(text: string): LockPackage[] {
  const out: LockPackage[] = [];
  for (const raw of text.replace(/\r/g, '').split('\n')) {
    const line = raw.replace(/\s+#.*$/, '').replace(/\s+--hash=\S+/g, '').replace(/\\$/, '').trim();
    if (!line || line.startsWith('#') || line.startsWith('-')) continue;
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([0-9][A-Za-z0-9.!+_*-]*)\s*(?:;.*)?$/.exec(line);
    if (!m || m[2]!.includes('*')) continue;
    out.push({ ecosystem: 'pypi', name: m[1]!, version: m[2]!, prod: true, source: 'requirements.txt' });
  }
  return out;
}

/** poetry.lock / uv.lock: `[[package]]` tables with name + version. */
export function parseTomlPackages(text: string, source: 'poetry.lock' | 'uv.lock'): LockPackage[] {
  const out: LockPackage[] = [];
  let cur: Record<string, string> | null = null;
  const flush = (): void => {
    if (!cur?.name || !cur.version) return;
    if (/\bvirtual\s*=|\beditable\s*=/.test(cur.source ?? '')) return; // the project itself
    let prod: boolean | undefined;
    if (cur.category) prod = cur.category !== 'dev';
    else if (cur.groups) prod = /["']main["']/.test(cur.groups);
    if (cur.optional === 'true') prod = false;
    out.push({ ecosystem: 'pypi', name: cur.name, version: cur.version, prod, source });
  };
  for (const raw of text.replace(/\r/g, '').split('\n')) {
    const t = raw.trim();
    if (t === '[[package]]') { flush(); cur = {}; continue; }
    if (t.startsWith('[') ) { if (!t.startsWith('[package.')) { flush(); cur = null; } continue; }
    if (!cur || raw.startsWith(' ')) continue;
    const m = /^(name|version|category|groups|optional|source)\s*=\s*(.+)$/.exec(t);
    if (m) cur[m[1]!] = m[2]!.replace(/^"|"$/g, '');
  }
  flush();
  return out;
}
