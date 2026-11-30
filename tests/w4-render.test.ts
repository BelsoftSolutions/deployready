import { IssuePresenter } from '../src/ui/IssuePresenter';
import { ExportManager } from '../src/ui/ExportManager';
import { HtmlReporter } from '../src/ui/HtmlReporter';
import { toCiJson } from '../src/core/CiGate';
import { makeFinding } from '../src/utils/finding';
import type { Finding, ScanReport } from '../src/types';

function f(over: Partial<Omit<Finding, 'id'>>): Finding {
  return makeFinding({
    rule: 'xss-sink', title: 'Unsafe HTML', severity: 'warning', category: 'security', source: 'static',
    description: 'desc', recommendation: 'sanitize it', file: 'src/a.tsx', line: 7, ...over,
  } as Omit<Finding, 'id'>);
}

function report(findings: Finding[], stack = 'nextjs'): ScanReport {
  const sev = (s: string) => findings.filter((x) => x.severity === s).length;
  return {
    target: '/app', startedAt: '2026-06-06T00:00:00Z', finishedAt: '', version: '9.9.9',
    stack: { stack, language: 'typescript', evidence: [] },
    graph: { root: '/app', stack: { stack, language: 'typescript', evidence: [] }, entryPoints: [], modules: [], routes: [], fileCount: 3 },
    findings, score: 60, summary: { critical: sev('critical'), warning: sev('warning'), info: sev('info'), total: findings.length },
  } as unknown as ScanReport;
}

const SAMPLE = [
  f({ rule: 'rls-not-enabled', severity: 'critical', title: 'Table "orders" has no row level security', file: 'supabase/migrations/001.sql', line: 3 }),
  f({ rule: 'cors-wildcard', severity: 'warning', title: 'CORS allows any origin', file: 'src/server.ts', line: 12 }),
  f({ rule: 'stripe-missing-idempotency', severity: 'info', title: 'Stripe call without idempotency key', file: 'src/pay.ts', line: 4 }),
];

function captureTerminal(r: ScanReport, opts?: { fixes?: boolean }): string {
  const lines: string[] = [];
  const spy = jest.spyOn(console, 'log').mockImplementation((...a: unknown[]) => { lines.push(a.join(' ')); });
  try { IssuePresenter.display(r, opts); } finally { spy.mockRestore(); }
  // IDs are hashes of the finding; keep the snapshot stable by masking them.
  return lines.join('\n').replace(/verify [0-9a-f]{12}/g, 'verify <hash>');
}

describe('w4 terminal output', () => {
  it('snapshot: three sample findings (critical shows the fix, others one Why line)', () => {
    expect(captureTerminal(report(SAMPLE))).toMatchSnapshot();
  });

  it('shows the fix for every finding with fixes: true', () => {
    const out = captureTerminal(report(SAMPLE), { fixes: true });
    expect((out.match(/How to fix:/g) ?? []).length).toBe(3);
  });

  it('prints Why it matters once per scored finding and the fix only for criticals by default', () => {
    const out = captureTerminal(report(SAMPLE));
    expect((out.match(/Why it matters:/g) ?? []).length).toBe(3);
    expect((out.match(/How to fix:/g) ?? []).length).toBe(1);
    expect(out).toContain('auth.uid() = user_id');
  });

  it('does not explain unverified suggestions or notes', () => {
    const out = captureTerminal(report([f({ rule: 'ai-finding', source: 'ai', unverified: true }), f({ rule: 'dynamic-skipped', note: true, severity: 'info' })]));
    expect(out).not.toContain('Why it matters:');
  });
});

describe('w4 other outputs', () => {
  it('markdown includes what can happen, fenced fix and verify', () => {
    const md = ExportManager.toMarkdown(report(SAMPLE));
    expect(md).toContain('- **What can happen:**');
    expect(md).toContain('- **How to fix:**');
    expect(md).toContain('```sql');
    expect(md).toContain('- **How DeployReady verifies it:**');
    expect((md.match(/```/g) ?? []).length % 2).toBe(0);
  });

  it('html includes the explanation with a code block and escapes content', () => {
    const html = HtmlReporter.render(report(SAMPLE));
    expect(html).toContain('What can happen:');
    expect(html).toContain('<pre class="f-code">');
    expect(html).toContain('How DeployReady verifies it:');
    expect(html).not.toContain('<script>alert');
  });

  it('json adds whatCanHappen, fix and verify and keeps the existing fields', () => {
    const r = report(SAMPLE);
    const body = toCiJson(r, 'critical') as { findings: Array<Record<string, unknown>> };
    const first = body.findings[0]!;
    for (const k of ['rule', 'title', 'severity', 'category', 'source', 'file', 'line', 'fixPrompt']) expect(first).toHaveProperty(k);
    expect(typeof first.whatCanHappen).toBe('string');
    expect(String(first.fix).length).toBeGreaterThan(10);
    expect(String(first.verify)).toContain('deployready verify');
    expect(String(first.verify)).toContain(String(SAMPLE[0]!.id));
  });

  it('every json finding has the three fields, even for an unknown rule', () => {
    const body = toCiJson(report([f({ rule: 'brand-new-rule', description: 'Something.', recommendation: 'Fix it.' })]), 'critical') as { findings: Array<Record<string, unknown>> };
    expect(body.findings[0]).toMatchObject({ whatCanHappen: 'Something.', fix: 'Fix it.' });
  });
});
