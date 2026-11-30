import * as fs from 'fs';
import * as path from 'path';
import { RULE_EXPLANATIONS, explainFinding, fixSegments, fixToPlain, detectFlavor } from '../src/analysis/explain';
import { makeFinding } from '../src/utils/finding';
import type { Finding } from '../src/types';

const ROOT = path.resolve(__dirname, '..');

function walk(dir: string, out: string[] = []): string[] {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else if (e.name.endsWith('.ts')) out.push(p);
  }
  return out;
}

/** Every rule id the scanner can emit, found in source (never the holdout) and in the development corpus. */
function scannerRuleIds(): Set<string> {
  const ids = new Set<string>();
  const id = '[a-z][a-z0-9]*(?:-[a-z0-9]+)+';
  for (const file of walk(path.join(ROOT, 'src'))) {
    if (file.includes(`${path.sep}explain${path.sep}`)) continue;
    const text = fs.readFileSync(file, 'utf8');
    for (const m of text.matchAll(new RegExp(`\\brule:\\s*'(${id})'`, 'g'))) ids.add(m[1] as string);
    // Unions in types: rule: 'a' | 'b'
    for (const m of text.matchAll(new RegExp(`rule:\\s*'${id}'(?:\\s*\\|\\s*'${id}')+`, 'g'))) {
      for (const n of m[0].matchAll(new RegExp(`'(${id})'`, 'g'))) ids.add(n[1] as string);
    }
    // Rule sets / tables whose entries are rule ids.
    if (/AUTHZ_RULES/.test(text) && file.endsWith('authzEngine.ts')) {
      const block = /AUTHZ_RULES[^=]*=\s*new Set\(\[([\s\S]*?)\]\)/.exec(text);
      for (const n of (block?.[1] ?? '').matchAll(new RegExp(`'(${id})'`, 'g'))) ids.add(n[1] as string);
    }
    // firebase/rules.ts: add(a, 'rule-id', ...) and add('rule-id', ...)
    if (file.endsWith(`firebase${path.sep}rules.ts`)) {
      for (const m of text.matchAll(new RegExp(`\\badd\\(\\s*(?:[a-zA-Z.]+,\\s*)?'(${id})'`, 'g'))) ids.add(m[1] as string);
    }
    if (file.endsWith(`active${path.sep}runner.ts`) || file.endsWith(`dynamic${path.sep}DynamicTester.ts`)) {
      for (const m of text.matchAll(new RegExp(`'(${id})'`, 'g'))) if (/^(bola-|tenant-isolation|privilege|jwt-not|dynamic-|active-skipped)/.test(m[1] as string)) ids.add(m[1] as string);
    }
  }
  const corpus = path.join(ROOT, 'benchmark', 'corpus');
  const expects: string[] = [];
  const collect = (d: string): void => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.isDirectory()) collect(path.join(d, e.name));
      else if (e.name === 'expect.json') expects.push(path.join(d, e.name));
    }
  };
  collect(corpus);
  for (const f of expects) {
    for (const m of fs.readFileSync(f, 'utf8').matchAll(/"rule"\s*:\s*"([a-z0-9-]+)"/g)) ids.add(m[1] as string);
  }
  return ids;
}

/** Ids that look like rules to the scraper above but are not (secret kinds, labels, other enums). */
const NOT_A_FINDING_RULE = new Set<string>();

describe('w4 plain-English layer: coverage guard', () => {
  it('scans a meaningful number of rule ids', () => {
    expect(scannerRuleIds().size).toBeGreaterThan(80);
  });

  it('every rule id in the scanner has an explanation (new rules cannot ship without one)', () => {
    const missing = [...scannerRuleIds()].filter((r) => !NOT_A_FINDING_RULE.has(r) && !RULE_EXPLANATIONS[r]).sort();
    expect(missing).toEqual([]);
  });
});

describe('w4 plain-English layer: lint', () => {
  const entries = Object.entries(RULE_EXPLANATIONS);

  it.each(entries)('%s has complete, short, well-formed text', (rule, t) => {
    expect(t.what.trim().length).toBeGreaterThan(20);
    expect(t.what.length).toBeLessThanOrEqual(280);
    expect(t.what).not.toMatch(/\n/);
    expect(t.fix.generic.trim().length).toBeGreaterThan(20);
    for (const [flavor, fix] of Object.entries(t.fix)) {
      expect(fix?.trim().length).toBeGreaterThan(10);
      const fences = (fix as string).match(/```/g)?.length ?? 0;
      expect(fences % 2).toBe(0);
      const prose = (fix as string).replace(/```[\s\S]*?```/g, '');
      expect((prose.match(/`/g)?.length ?? 0) % 2).toBe(0);
      expect(flavor).toMatch(/^(generic|supabase|next|express|fastapi|flask|python|firebase|vite)$/);
    }
    expect((t.what.match(/`/g)?.length ?? 0) % 2).toBe(0);
    if (t.verify) {
      expect(t.verify).toContain('deployready verify <id>');
      expect((t.verify.match(/`/g)?.length ?? 0) % 2).toBe(0);
    }
    expect(rule).toMatch(/^[a-z0-9-]+$/);
  });

  it('snippets contain no real-looking keys', () => {
    const all = entries.map(([, t]) => Object.values(t.fix).join('\n') + t.what).join('\n');
    expect(all).not.toMatch(/sk_(live|test)_[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{12,}|eyJ[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}/);
  });
});

function finding(over: Partial<Finding>): Finding {
  return makeFinding({
    rule: 'xss-sink',
    title: 't',
    severity: 'warning',
    category: 'security',
    source: 'static',
    description: 'desc',
    recommendation: 'rec',
    ...over,
  });
}

describe('w4 plain-English layer: explainFinding', () => {
  it('always returns the three non-empty fields, including for unknown rules', () => {
    const x = explainFinding(finding({ rule: 'totally-new-rule', description: 'Plain description.', recommendation: 'Do the thing.' }));
    expect(x.whatCanHappen).toBe('Plain description.');
    expect(x.fix).toBe('Do the thing.');
    expect(x.verify).toContain('deployready verify');
  });

  it('never exceeds 280 characters for whatCanHappen, even for a long fallback description', () => {
    const x = explainFinding(finding({ rule: 'unknown-x', description: 'a'.repeat(900) }));
    expect(x.whatCanHappen.length).toBeLessThanOrEqual(280);
  });

  it('fills the finding id in the verify line and uses the live wording for live findings', () => {
    const live = explainFinding(finding({ rule: 'supabase-anon-read', source: 'dynamic' }));
    expect(live.verify).toContain('verify ' + finding({ rule: 'supabase-anon-read', source: 'dynamic' }).id);
    expect(live.verify).toMatch(/repeats the attack and a control request/);
    const stat = explainFinding(finding({ rule: 'xss-sink' }));
    expect(stat.verify).toMatch(/re-scans the code/);
    expect(stat.verify).not.toContain('<id>');
  });

  it('picks the fix variant from the stack and the file', () => {
    const missing = (file: string, stack: string) => explainFinding(finding({ rule: 'missing-auth-route', file }), { stack }).fix;
    expect(missing('src/app/api/x/route.ts', 'nextjs')).toContain('NextResponse');
    expect(missing('server.js', 'express')).toContain('requireAuth');
    expect(missing('app/main.py', 'fastapi')).toContain('Depends(get_current_user)');
    expect(missing('app.py', 'flask')).toContain('login_required');
    expect(missing('x.js', 'unknown')).toMatch(/Check the session/);
  });

  it('uses the Vite variant when the stack evidence says vite, and Supabase for supabase paths', () => {
    expect(explainFinding(finding({ rule: 'supabase-service-role', file: 'src/lib/db.ts' }), { evidence: ['vite'] }).fix).toBeTruthy();
    expect(explainFinding(finding({ rule: 'hardcoded-secret', file: 'src/a.ts' }), { evidence: ['vite', 'react'] }).fix).toContain('VITE_');
    expect(detectFlavor(finding({ rule: 'edge-function-no-auth', file: 'supabase/functions/x/index.ts' }))).toBe('supabase');
    expect(detectFlavor(finding({ rule: 'firebase-rules-open', file: 'firestore.rules' }))).toBe('firebase');
  });

  it('ships the key correct snippets', () => {
    expect(RULE_EXPLANATIONS['rls-not-enabled']!.fix.generic).toContain('auth.uid() = user_id');
    expect(RULE_EXPLANATIONS['stripe-webhook-unverified']!.fix.next).toContain('stripe.webhooks.constructEvent');
    expect(RULE_EXPLANATIONS['xss-sink']!.fix.generic).toContain('DOMPurify.sanitize');
    expect(RULE_EXPLANATIONS['sql-injection']!.fix.generic).toContain('$1');
    expect(RULE_EXPLANATIONS['supabase-service-role']!.fix.next).toContain('NEXT_PUBLIC_');
  });

  it('fixToPlain and fixSegments handle fenced code', () => {
    const fix = 'Do this:\n```ts\nconst a = 1;\n```\nThen that.';
    expect(fixToPlain(fix)).toBe('Do this:\n    const a = 1;\nThen that.');
    expect(fixSegments(fix)).toEqual([
      { code: false, text: 'Do this:' },
      { code: true, text: 'const a = 1;' },
      { code: false, text: 'Then that.' },
    ]);
  });
});
