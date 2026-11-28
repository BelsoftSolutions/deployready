import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { generateSbom, parsePackageLock, parsePnpmLock, parseRequirements, parseTomlPackages, parseYarnLock, purlFor, splitPnpmKey } from '../src/sbom';
import { buildProgram } from '../src/cli/Commands';

const SHA512 = 'sha512-' + Buffer.alloc(64, 7).toString('base64');
const PKG_LOCK = JSON.stringify({
  name: 'demo', version: '1.2.3', lockfileVersion: 3,
  packages: {
    '': { name: 'demo', version: '1.2.3', dependencies: { express: '^4.0.0' } },
    'node_modules/express': { version: '4.18.2', integrity: SHA512 },
    'node_modules/@babel/core': { version: '7.24.0', dev: true },
    'node_modules/express/node_modules/debug': { version: '2.6.9' },
    'node_modules/fsevents': { version: '2.3.3', optional: true },
    'node_modules/linked': { resolved: 'packages/linked', link: true },
    'packages/linked': { version: '0.0.1' },
  },
});

function project(files: Record<string, string>): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-sbom-'));
  for (const [n, c] of Object.entries(files)) fs.writeFileSync(path.join(d, n), c);
  return d;
}

describe('lockfile parsers', () => {
  it('package-lock v3: names, nested node_modules, dev/optional scope, links and workspaces skipped', () => {
    const p = parsePackageLock(PKG_LOCK);
    expect(p.map((x) => `${x.name}@${x.version}:${x.prod}`).sort()).toEqual(['@babel/core@7.24.0:false', 'debug@2.6.9:true', 'express@4.18.2:true', 'fsevents@2.3.3:false']);
  });
  it('package-lock v1 (nested dependencies)', () => {
    const p = parsePackageLock(JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: '1.0.0', dependencies: { b: { version: '2.0.0', dev: true } } } } }));
    expect(p.map((x) => `${x.name}@${x.version}:${x.prod}`)).toEqual(['a@1.0.0:true', 'b@2.0.0:false']);
  });
  it('pnpm keys across lockfile versions', () => {
    expect(splitPnpmKey("'/@scope/name@1.2.3(peer@1.0.0)'")).toEqual({ name: '@scope/name', version: '1.2.3' });
    expect(splitPnpmKey('name@1.2.3')).toEqual({ name: 'name', version: '1.2.3' });
    expect(splitPnpmKey('/name/1.2.3_peer@1')).toEqual({ name: 'name', version: '1.2.3' });
    expect(splitPnpmKey('/@scope/name/1.2.3')).toEqual({ name: '@scope/name', version: '1.2.3' });
    expect(splitPnpmKey('link:../x')).toBeNull();
  });
  it('pnpm v6 uses the dev flag; v9 derives production reach from importers and snapshots', () => {
    const v6 = `lockfileVersion: '6.0'\n\npackages:\n\n  /left-pad@1.3.0:\n    resolution: {integrity: ${SHA512}}\n    dev: false\n\n  /jest@29.0.0:\n    resolution: {integrity: ${SHA512}}\n    dev: true\n`;
    const p6 = parsePnpmLock(v6);
    expect(p6.map((x) => `${x.name}:${x.prod}`)).toEqual(['left-pad:true', 'jest:false']);
    expect(p6[0]!.integrity).toBe(SHA512);
    const v9 = `lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      express:\n        specifier: ^4.0.0\n        version: 4.18.2\n    devDependencies:\n      jest:\n        specifier: ^29.0.0\n        version: 29.0.0\n\npackages:\n\n  express@4.18.2:\n    resolution: {integrity: ${SHA512}}\n\n  debug@2.6.9:\n    resolution: {integrity: ${SHA512}}\n\n  jest@29.0.0:\n    resolution: {integrity: ${SHA512}}\n\nsnapshots:\n\n  express@4.18.2:\n    dependencies:\n      debug: 2.6.9\n\n  debug@2.6.9: {}\n\n  jest@29.0.0: {}\n`;
    expect(parsePnpmLock(v9).map((x) => `${x.name}:${x.prod}`)).toEqual(['express:true', 'debug:true', 'jest:false']);
  });
  it('pnpm lockfile with a leading environment document', () => {
    const t = `---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n\n---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      ms:\n        specifier: ^2.0.0\n        version: 2.1.3\n\npackages:\n\n  ms@2.1.3:\n    resolution: {integrity: ${SHA512}}\n\nsnapshots:\n\n  ms@2.1.3: {}\n`;
    expect(parsePnpmLock(t).map((x) => `${x.name}@${x.version}:${x.prod}`)).toEqual(['ms@2.1.3:true']);
  });
  it('yarn v1 and berry, with production closure from package.json', () => {
    const v1 = `# yarn lockfile v1\n\n\n"@babel/core@^7.0.0":\n  version "7.24.0"\n  resolved "https://x/y"\n  integrity ${SHA512}\n\nexpress@^4.0.0, express@^4.18.0:\n  version "4.18.2"\n  dependencies:\n    debug "2.6.9"\n\ndebug@2.6.9:\n  version "2.6.9"\n`;
    const direct = new Set(['express\u0000^4.0.0']);
    const p = parseYarnLock(v1, direct);
    expect(p.map((x) => `${x.name}@${x.version}:${x.prod}`)).toEqual(['@babel/core@7.24.0:false', 'express@4.18.2:true', 'debug@2.6.9:true']);
    expect(p[0]!.integrity).toBe(SHA512);
    expect(parseYarnLock(v1).every((x) => x.prod === undefined)).toBe(true);
    const berry = `__metadata:\n  version: 6\n\n"app@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "app@workspace:."\n\n"left-pad@npm:^1.3.0":\n  version: 1.3.0\n  resolution: "left-pad@npm:1.3.0"\n  checksum: abc\n`;
    expect(parseYarnLock(berry).map((x) => `${x.name}@${x.version}`)).toEqual(['left-pad@1.3.0']);
  });
  it('requirements.txt: pinned only', () => {
    const p = parseRequirements('# c\nFlask==2.3.2\nrequests[security]==2.31.0 ; python_version>"3"\nnumpy>=1.0\n-r other.txt\ngit+https://x/y.git\nDjango_REST.framework===3.14.0 --hash=sha256:abc\nfoo==1.*\n');
    expect(p.map((x) => `${x.name}@${x.version}`)).toEqual(['Flask@2.3.2', 'requests@2.31.0', 'Django_REST.framework@3.14.0']);
  });
  it('poetry.lock and uv.lock', () => {
    const poetry = `[[package]]\nname = "flask"\nversion = "2.3.2"\ncategory = "main"\n\n[package.dependencies]\nclick = ">=8"\n\n[[package]]\nname = "pytest"\nversion = "7.4.0"\ncategory = "dev"\n\n[metadata]\nlock-version = "2.0"\n`;
    expect(parseTomlPackages(poetry, 'poetry.lock').map((x) => `${x.name}:${x.prod}`)).toEqual(['flask:true', 'pytest:false']);
    const uv = `version = 1\n\n[[package]]\nname = "myapp"\nversion = "0.1.0"\nsource = { virtual = "." }\n\n[[package]]\nname = "httpx"\nversion = "0.27.0"\nsource = { registry = "https://pypi.org/simple" }\n`;
    expect(parseTomlPackages(uv, 'uv.lock').map((x) => x.name)).toEqual(['httpx']);
  });
  it('malformed input yields nothing, never throws', () => {
    expect(parsePackageLock('{')).toEqual([]);
    expect(parsePnpmLock('packages:\n\tbad')).toEqual([]);
    expect(parseYarnLock('garbage')).toEqual([]);
  });
});

describe('purl', () => {
  it('encodes scoped npm names and normalizes pypi names', () => {
    expect(purlFor({ ecosystem: 'npm', name: '@babel/core', version: '7.24.0' })).toBe('pkg:npm/%40babel/core@7.24.0');
    expect(purlFor({ ecosystem: 'npm', name: 'express', version: '4.18.2' })).toBe('pkg:npm/express@4.18.2');
    expect(purlFor({ ecosystem: 'pypi', name: 'Django_REST.framework', version: '3.14.0' })).toBe('pkg:pypi/django-rest-framework@3.14.0');
  });
});

describe('generateSbom', () => {
  it('builds a valid CycloneDX 1.5 document, sorted and reproducible', async () => {
    const d = project({ 'package.json': JSON.stringify({ name: 'demo', version: '1.2.3' }), 'package-lock.json': PKG_LOCK, 'requirements.txt': 'Flask==2.3.2\n' });
    try {
      const a = await generateSbom(d, { toolVersion: '0.7.0' });
      const b = await generateSbom(d, { toolVersion: '0.7.0' });
      expect(JSON.stringify(a.bom)).toBe(JSON.stringify(b.bom));
      const bom = a.bom as any;
      expect(bom).toMatchObject({ bomFormat: 'CycloneDX', specVersion: '1.5', version: 1 });
      expect(bom.serialNumber).toMatch(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
      expect(bom.metadata.timestamp).toBeUndefined();
      expect(bom.metadata.component).toMatchObject({ type: 'application', name: 'demo', version: '1.2.3' });
      expect(bom.metadata.tools.components[0]).toMatchObject({ name: 'deployready', version: '0.7.0' });
      const purls = bom.components.map((c: any) => c.purl);
      expect(purls).toEqual([...purls].sort());
      expect(purls).toEqual(['pkg:npm/%40babel/core@7.24.0', 'pkg:npm/debug@2.6.9', 'pkg:npm/express@4.18.2', 'pkg:npm/fsevents@2.3.3', 'pkg:pypi/flask@2.3.2']);
      for (const c of bom.components) {
        expect(c).toMatchObject({ type: 'library' });
        expect(typeof c.name).toBe('string');
        expect(typeof c.version).toBe('string');
        expect(['required', 'optional']).toContain(c.scope);
        expect(c['bom-ref']).toBe(c.purl);
      }
      const babel = bom.components[0];
      expect(babel).toMatchObject({ group: '@babel', name: 'core', scope: 'optional' });
      const express = bom.components.find((c: any) => c.name === 'express');
      expect(express.scope).toBe('required');
      expect(express.hashes).toEqual([{ alg: 'SHA-512', content: Buffer.alloc(64, 7).toString('hex') }]);
      expect(a.sources).toEqual(['package-lock.json', 'requirements.txt']);
    } finally { fs.rmSync(d, { recursive: true, force: true }); }
  });
  it('only adds a timestamp when asked, and merges a package seen in two lockfiles as required', async () => {
    const d = project({
      'package-lock.json': JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/x': { version: '1.0.0', dev: true } } }),
      'yarn.lock': 'x@^1.0.0:\n  version "1.0.0"\n',
    });
    try {
      const r = await generateSbom(d, { toolVersion: '0.7.0', timestamp: '2026-01-01T00:00:00.000Z' });
      const bom = r.bom as any;
      expect(bom.metadata.timestamp).toBe('2026-01-01T00:00:00.000Z');
      expect(bom.components).toHaveLength(1);
      expect(bom.components[0].scope).toBe('required');
      expect(bom.components[0].properties.map((p: any) => p.value)).toEqual(['package-lock.json', 'yarn.lock']);
      expect(bom.metadata.component.name).toBe(path.basename(d));
    } finally { fs.rmSync(d, { recursive: true, force: true }); }
  });
  it('reports a lockfile it cannot read instead of silently skipping it', async () => {
    const d = project({ 'package-lock.json': '{oops' });
    try {
      const r = await generateSbom(d, { toolVersion: '0.7.0' });
      expect(r.sources).toEqual([]);
      expect(r.notes[0]).toContain('package-lock.json');
    } finally { fs.rmSync(d, { recursive: true, force: true }); }
  });
});

describe('deployready sbom command', () => {
  it('writes the file, and fails clearly when there is no lockfile', async () => {
    const d = project({ 'requirements.txt': 'flask==2.3.2\n' });
    const out = path.join(d, 'bom.json');
    const old = process.exitCode;
    try {
      await buildProgram().parseAsync(['node', 'deployready', 'sbom', d, '--output', out]);
      expect(JSON.parse(fs.readFileSync(out, 'utf8')).components[0].purl).toBe('pkg:pypi/flask@2.3.2');
      const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-sbom-empty-'));
      const err = jest.spyOn(console, 'error').mockImplementation(() => undefined);
      await buildProgram().parseAsync(['node', 'deployready', 'sbom', empty]);
      expect(process.exitCode).toBe(1);
      expect(err.mock.calls.join(' ')).toContain('No supported lockfile');
      err.mockRestore();
      fs.rmSync(empty, { recursive: true, force: true });
    } finally { process.exitCode = old; fs.rmSync(d, { recursive: true, force: true }); }
  });
});
