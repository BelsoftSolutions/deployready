import * as fs from 'fs';
import * as path from 'path';
import type { Finding } from '../src/types';
import { CRITICAL_ALLOWED, CRITICAL_CAPPED_REVIEWED, CRITICAL_LIVE_ONLY, applyCriticalTier, isCriticalAllowed, setCriticalTierEnabled, tierFinding } from '../src/analysis/criticalTier';
import { IssueAggregator } from '../src/analysis/IssueAggregator';
import { shouldFail, summarize } from '../src/core/CiGate';
import { scanFiles } from './w2-helpers';

const mk = (rule: string, over: Partial<Finding> = {}): Finding => ({
  id: `${rule}-1`, rule, title: rule, severity: 'critical', category: 'security', source: 'static', description: 'd', recommendation: 'r', file: 'a.ts', line: 1, ...over,
});

describe('w3c: proven-only critical tier', () => {
  beforeAll(() => setCriticalTierEnabled(true));
  afterAll(() => setCriticalTierEnabled(false));

  it('keeps an allowed rule critical and untouched', () => {
    const f = mk('rls-permissive-policy');
    expect(tierFinding(f)).toBe(f);
  });

  it('caps an unlisted static critical at warning, keeps the original and explains why', () => {
    const out = tierFinding(mk('brand-new-rule'));
    expect(out.severity).toBe('warning');
    expect(out.wouldBe).toBe('critical');
    expect(out.description).toMatch(/heuristic, not proven/);
  });

  it('is idempotent and leaves warnings, info, notes, unverified, live and engine findings alone', () => {
    const capped = tierFinding(mk('sql-injection'));
    expect(tierFinding(capped)).toBe(capped);
    for (const f of [mk('sql-injection', { severity: 'warning' }), mk('sql-injection', { severity: 'info' }), mk('sql-injection', { note: true }),
      mk('sql-injection', { unverified: true }), mk('sql-injection', { source: 'dynamic' }), mk('sql-injection', { source: 'engine:semgrep' })]) {
      expect(tierFinding(f)).toBe(f);
    }
    const list = [mk('ssrf'), mk('hardcoded-secret')];
    applyCriticalTier(list);
    applyCriticalTier(list);
    expect(list.map((f) => f.severity)).toEqual(['warning', 'critical']);
  });

  it('every path through the aggregator applies the cap, and the gate only sees capped severities', () => {
    const { findings, summary } = IssueAggregator.process([mk('open-redirect', { id: 'x1' }), mk('rls-not-enabled', { id: 'x2', line: 2 })]);
    expect(findings.find((f) => f.rule === 'open-redirect')?.severity).toBe('warning');
    expect(summary.critical).toBe(1);
    expect(shouldFail(summarize(findings.filter((f) => f.rule === 'open-redirect')), 'critical')).toBe(false);
    expect(shouldFail(summary, 'critical')).toBe(true);
  });

  it('the static scan caps a heuristic critical and keeps a provider-shaped secret critical', async () => {
    const key = 'sk_' + 'live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2';
    const found = await scanFiles({
      // Request input that reaches the query through a variable: still heuristic, so capped. (0.8.1: `request.args[...]`
      // inside the query is proven injection and stays critical, see v081-injection-secrets.test.ts.)
      'app.py': 'from flask import request\n@app.route("/q")\ndef q():\n    uid = request.args[\'id\']\n    cur.execute(f"select * from t where id = {uid}")\n',
      'config.js': `const k = "${key}";\n`,
    });
    const sqli = found.filter((f) => f.rule === 'py-sql-fstring' || f.rule === 'sql-injection');
    expect(sqli.length).toBeGreaterThan(0);
    for (const f of sqli) expect(f.severity).not.toBe('critical');
    expect(sqli.some((f) => f.wouldBe === 'critical')).toBe(true);
    expect(found.some((f) => f.rule === 'hardcoded-secret' && f.severity === 'critical')).toBe(true);
  });

  it('registry lists do not overlap', () => {
    for (const r of Object.keys(CRITICAL_ALLOWED)) {
      expect(CRITICAL_CAPPED_REVIEWED.has(r)).toBe(false);
      expect(CRITICAL_LIVE_ONLY.has(r)).toBe(false);
    }
    for (const r of CRITICAL_LIVE_ONLY) expect(CRITICAL_CAPPED_REVIEWED.has(r)).toBe(false);
  });

  it('every rule that can emit critical in src is in the registry or explicitly reviewed (new rules cannot sneak in)', () => {
    const root = path.join(__dirname, '..', 'src');
    const files: string[] = [];
    const walk = (d: string): void => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else if (p.endsWith('.ts')) files.push(p);
      }
    };
    walk(root);
    const known = (r: string): boolean => isCriticalAllowed(r) || CRITICAL_CAPPED_REVIEWED.has(r) || CRITICAL_LIVE_ONLY.has(r);
    // The extra ids are ones the heuristic below cannot see (rules declared in tables or through helper calls).
    const candidates = new Set<string>(['rls-not-enabled', 'rls-permissive-policy', 'missing-auth-route', 'storage-policy-permissive', 'gha-script-injection', 'gha-pull-request-target-checkout', 'docker-secret-in-env']);
    const ruleRe = /\brule:\s*['"`]([a-z0-9-]+)['"`]/g;
    for (const f of files) {
      const lines = fs.readFileSync(f, 'utf8').split('\n');
      lines.forEach((line, i) => {
        for (const m of line.matchAll(ruleRe)) {
          if (/critical/.test(lines.slice(Math.max(0, i - 3), i + 40).join('\n'))) candidates.add(m[1]!);
        }
      });
    }
    // Not detector rules: severity-policy tables and report plumbing mention these next to the word "critical".
    const notRules = new Set(['dynamic-skipped', 'dynamic-routes-skipped']);
    const unknown = [...candidates].filter((r) => !notRules.has(r) && !known(r)).sort();
    expect(unknown).toEqual([]);
  });
});
