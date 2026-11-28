import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { fingerprintAll } from '../src/core/baselineFingerprint';
import { assertLoopback } from '../src/dynamic/httpClient';
import { readFirebaseFiles } from '../src/firebase/static';
import { FileWalker } from '../src/utils/FileWalker';
import type { Finding } from '../src/types';

const adv = (id: string): Finding =>
  ({ rule: 'dependency-vulnerability', title: id, severity: 'warning', category: 'security', source: 'engine:npm-audit', file: 'package-lock.json', dedupeKey: `npm-audit:${id}` }) as unknown as Finding;

describe('0.6.1 follow-ups', () => {
  it('baseline fingerprints of lockfile advisories do not shift when one advisory disappears', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-fp-'));
    const all = fingerprintAll([adv('a'), adv('b'), adv('c')], root);
    const fewer = fingerprintAll([adv('b'), adv('c')], root);
    const fpOf = (list: typeof all, id: string) => list.find((x) => x.finding.title === id)!.fingerprint;
    expect(fpOf(fewer, 'b')).toBe(fpOf(all, 'b'));
    expect(fpOf(fewer, 'c')).toBe(fpOf(all, 'c'));
  });

  it('fingerprints without a dedupeKey are unchanged (existing baselines keep matching)', () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-fp-'));
    const f = { rule: 'x', title: 't', severity: 'warning', category: 'security', source: 'static', file: 'a.js' } as unknown as Finding;
    expect(fingerprintAll([f], root)[0]!.fingerprint).toMatch(/^[0-9a-f]{20}\.0$/);
  });

  it('accepts bracketed IPv6 loopback', () => {
    expect(() => assertLoopback('http://[::1]:3000/')).not.toThrow();
    expect(() => assertLoopback('http://[2001:db8::1]/')).toThrow();
  });

  it('Firebase file discovery honours --exclude', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-fb-'));
    fs.mkdirSync(path.join(root, 'vendor'));
    fs.writeFileSync(path.join(root, 'vendor', 'firestore.rules'), 'x');
    fs.writeFileSync(path.join(root, 'firestore.rules'), 'y');
    FileWalker.setExtraExcludes(['vendor/']);
    try {
      const { files } = await readFirebaseFiles(root);
      expect(files.map((f) => f.relPath)).toEqual(['firestore.rules']);
    } finally {
      FileWalker.setExtraExcludes([]);
    }
  });

  it('upgrades a saved copy of the pre-0.6.1 default port list', async () => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-home-'));
    const spy = jest.spyOn(require('os') as typeof os, 'homedir').mockReturnValue(home);
    try {
      await jest.isolateModulesAsync(async () => {
        const { ConfigManager, DEFAULT_PORTS } = await import('../src/config/ConfigManager');
        fs.mkdirSync(path.dirname(ConfigManager.configPath()), { recursive: true });
        fs.writeFileSync(ConfigManager.configPath(), JSON.stringify({ defaultPorts: [3000, 5000, 8000, 8080, 4000] }));
        expect((await ConfigManager.load()).defaultPorts).toEqual(DEFAULT_PORTS);
        fs.writeFileSync(ConfigManager.configPath(), JSON.stringify({ defaultPorts: [9999] }));
        expect((await ConfigManager.load()).defaultPorts).toEqual([9999]);
      });
    } finally {
      spy.mockRestore();
    }
  });
});
