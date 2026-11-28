/** CycloneDX 1.5 JSON built from lockfile packages. Deterministic: sorted, no clock unless asked. */
import * as crypto from 'crypto';
import { normalizePypi, type LockPackage } from './lockfiles';

export interface BomOptions {
  appName: string;
  appVersion?: string;
  toolVersion: string;
  /** ISO timestamp to embed; omitted by default so two runs are byte-identical. */
  timestamp?: string;
}

export interface Component {
  type: 'library';
  'bom-ref': string;
  group?: string;
  name: string;
  version: string;
  scope: 'required' | 'optional';
  purl: string;
  hashes?: Array<{ alg: string; content: string }>;
  properties?: Array<{ name: string; value: string }>;
}

export function purlFor(p: Pick<LockPackage, 'ecosystem' | 'name' | 'version'>): string {
  if (p.ecosystem === 'pypi') return `pkg:pypi/${encodeURIComponent(normalizePypi(p.name))}@${encodeURIComponent(p.version)}`;
  // npm: the scope's @ is percent-encoded, the slash is not.
  const name = p.name.startsWith('@') ? `%40${p.name.slice(1).split('/').map(encodeURIComponent).join('/')}` : encodeURIComponent(p.name);
  return `pkg:npm/${name}@${encodeURIComponent(p.version)}`;
}

const ALGS: Record<string, string> = { sha1: 'SHA-1', sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };
const HEX_LEN: Record<string, number> = { 'SHA-1': 40, 'SHA-256': 64, 'SHA-384': 96, 'SHA-512': 128 };

function hashOf(integrity: string | undefined): { alg: string; content: string } | undefined {
  const m = integrity ? /^(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/]+=*)$/.exec(integrity.split(' ')[0]!) : null;
  if (!m) return undefined;
  const alg = ALGS[m[1]!]!;
  const content = Buffer.from(m[2]!, 'base64').toString('hex');
  return content.length === HEX_LEN[alg] ? { alg, content } : undefined;
}

export function buildComponents(pkgs: LockPackage[]): Component[] {
  const byPurl = new Map<string, Component>();
  for (const p of pkgs) {
    const purl = purlFor(p);
    const scope = p.prod === false ? 'optional' : 'required';
    const prev = byPurl.get(purl);
    if (prev) {
      if (scope === 'required') prev.scope = 'required'; // needed anywhere = required
      if (!prev.properties!.some((x) => x.value === p.source)) prev.properties!.push({ name: 'deployready:lockfile', value: p.source });
      if (!prev.hashes) { const h = hashOf(p.integrity); if (h) prev.hashes = [h]; }
      continue;
    }
    const c: Component = { type: 'library', 'bom-ref': purl, name: p.name, version: p.version, scope, purl, properties: [{ name: 'deployready:lockfile', value: p.source }] };
    if (p.ecosystem === 'npm' && p.name.startsWith('@')) { const [g, n] = p.name.split('/'); c.group = g; c.name = n ?? p.name; }
    const h = hashOf(p.integrity);
    if (h) c.hashes = [h];
    byPurl.set(purl, c);
  }
  const list = [...byPurl.values()].sort((a, b) => (a.purl < b.purl ? -1 : a.purl > b.purl ? 1 : 0));
  for (const c of list) c.properties!.sort((a, b) => (a.value < b.value ? -1 : 1));
  return list;
}

export function buildBom(pkgs: LockPackage[], o: BomOptions): Record<string, unknown> {
  const components = buildComponents(pkgs);
  const root = { type: 'application', 'bom-ref': `app:${o.appName}`, name: o.appName, ...(o.appVersion ? { version: o.appVersion } : {}) };
  // Same inputs -> same serial number (a UUID derived from the content hash), so SBOMs diff cleanly.
  const h = crypto.createHash('sha256').update(JSON.stringify([o.appName, o.appVersion ?? '', components.map((c) => c.purl)])).digest('hex');
  const serial = `urn:uuid:${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: serial,
    version: 1,
    metadata: {
      ...(o.timestamp ? { timestamp: o.timestamp } : {}),
      tools: { components: [{ type: 'application', name: 'deployready', version: o.toolVersion }] },
      component: root,
    },
    components,
    dependencies: [{ ref: root['bom-ref'], dependsOn: [] }],
  };
}
