import { createHash } from 'crypto';
import { HtmlReporter } from '../src/ui/HtmlReporter';
import { makeFinding } from '../src/utils/finding';
import type { ScanReport } from '../src/types';

function report(findings: ReturnType<typeof makeFinding>[] = []): ScanReport {
  return {
    target: '/app', startedAt: '2026-06-06T00:00:00Z', finishedAt: '', version: '0.1.0',
    stack: { stack: 'express', language: 'javascript', evidence: [] },
    graph: { root: '/app', stack: { stack: 'express', language: 'javascript', evidence: [] }, entryPoints: [], modules: [], routes: [], fileCount: 3 },
    findings, score: 62, summary: { critical: 1, warning: 0, info: 0, total: findings.length },
  } as unknown as ScanReport;
}

describe('HtmlReporter CSP', () => {
  const evil = '</script><script>alert(1)</script>';
  const html = HtmlReporter.render(
    report([
      makeFinding({
        rule: 'x', title: evil, description: evil, severity: 'critical', category: 'security', source: 'static',
        file: 'a.js', line: 1, recommendation: evil,
      }),
    ]),
  );

  it('has a CSP meta whose script hash matches every inline script', () => {
    const meta = /<meta http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html);
    expect(meta).not.toBeNull();
    const policy = meta![1];
    expect(policy).toContain("default-src 'none'");
    expect(policy).toContain("base-uri 'none'");
    expect(policy).toContain("form-action 'none'");
    expect(policy).toContain('img-src data:');
    const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
    expect(scripts.length).toBe(1);
    for (const body of scripts) {
      const h = createHash('sha256').update(body, 'utf8').digest('base64');
      expect(policy).toContain(`script-src 'sha256-${h}'`);
    }
    expect(html).not.toMatch(/<script\s+src=/i);
  });

  it('has no inline event handler attributes', () => {
    const tags = html.replace(/<script>[\s\S]*?<\/script>/g, '').match(/<[a-z][^>]*>/gi) ?? [];
    for (const t of tags) expect(t).not.toMatch(/\son\w+\s*=/i);
  });

  it('keeps attacker-controlled finding text escaped', () => {
    expect(html).not.toContain(evil);
    expect((html.match(/<script>/g) ?? []).length).toBe(1);
    expect(html).toContain('&lt;/script&gt;&lt;script&gt;alert(1)');
  });
});
