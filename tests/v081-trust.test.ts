/**
 * 0.8.1 trust fixes found by the 100-app benchmark:
 *  - `feedback` must never print a key, even one cut in half by line shortening;
 *  - Gitleaks hits on public-by-design keys and docs placeholders are not critical;
 *  - `verify` / `verify_all` never call a finding fixed when nothing in the project changed.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { buildFeedback, excerptFor, scrubResidue } from '../src/cli/feedbackCmd';
import { judgeGitleaksHit, gitleaksToFindings, type GitleaksHit } from '../src/secrets/gitleaks';
import { loadOriginal, projectUnchangedSince } from '../src/cli/verifyCmd';
import { treeFingerprint } from '../src/core/treeFingerprint';
import { Verifier } from '../src/core/Verifier';
import { DeployReadyTools } from '../src/mcp/tools';
import type { Finding } from '../src/types';

const b64 = (o: object): string => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (role: string): string =>
  `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role, iat: 1700000000, exp: 2000000000 })}.${'Xk3vQ9pL2mN8rT5wY7zA1bC4dE6fG0hJ2kL4mN6pQ8r'}`;

function tmp(prefix: string): string {
  return fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
}

const finding = (file: string, line: number, extra: Partial<Finding> = {}): Finding =>
  ({ id: 'abc123abc123', rule: 'hardcoded-secret', title: 't', severity: 'critical', category: 'security', source: 'static', description: 'd', recommendation: 'r', file, line, ...extra }) as Finding;

describe('0.8.1 feedback never leaks a key', () => {
  it('redacts a JWT on a line longer than the excerpt limit (0.8.0 cut it first, then missed it)', () => {
    const root = tmp('v081-fb-');
    for (const role of ['anon', 'service_role']) {
      const key = jwt(role);
      fs.writeFileSync(path.join(root, '.env'), `VITE_SUPABASE_URL="https://abcdefghijklmnopqrst.supabase.co"\nVITE_SUPABASE_PUBLISHABLE_KEY_FOR_THE_BROWSER_CLIENT="${key}"\n`);
      const fb = buildFeedback({ type: 'fp', root, finding: finding('.env', 2) });
      const all = `${fb.body}\n${decodeURIComponent(fb.url)}`;
      expect(all).not.toMatch(/eyJ[A-Za-z0-9_-]{8,}/);
      expect(all).not.toContain(key.split('.')[1]!.slice(0, 20));
      expect(fb.body).toContain('«REDACTED»');
    }
  });

  it('masks JWT fragments and long random tokens as a last line of defence, but keeps normal code', () => {
    expect(scrubResidue(`key = "${jwt('anon').slice(0, 120)}"`)).not.toMatch(/eyJ/);
    expect(scrubResidue('const t = "Qm9vbGVhbkZsYWdzQW5kU29tZVJhbmRvbTEyMzQ1Njc4OTA";')).toContain('«REDACTED»');
    expect(scrubResidue('const user = await db.users.findUnique({ where: { id } });')).toBe('const user = await db.users.findUnique({ where: { id } });');
    // a git commit sha is not a secret
    expect(scrubResidue('rev: 8f6efe7a1b2c3d4e5f60718293a4b5c6d7e8f901')).toContain('8f6efe7a1b2c3d4e5f60718293a4b5c6d7e8f901');
  });

  it('excerptFor still shortens long lines', () => {
    const root = tmp('v081-fb2-');
    fs.writeFileSync(path.join(root, 'a.ts'), `const s = "${'word '.repeat(100)}";\n`);
    expect(excerptFor(root, 'a.ts', 1)).toContain('…');
  });
});

describe('0.8.1 Gitleaks hits are re-judged from the line', () => {
  const hit = (ruleId: string, file = 'src/client.ts'): GitleaksHit => ({ ruleId, description: '', file, line: 1 });

  it('drops a Supabase anon key (public by design)', () => {
    expect(judgeGitleaksHit(hit('jwt', '.env'), `VITE_SUPABASE_PUBLISHABLE_KEY="${jwt('anon')}"`).kind).toBe('public');
    expect(judgeGitleaksHit(hit('jwt'), `export const supabase = createClient(URL, "${jwt('anon')}");`).kind).toBe('public');
  });

  it('keeps a service_role key critical', () => {
    const v = judgeGitleaksHit(hit('jwt', 'supabase/migrations/1.sql'), `headers:='{"Authorization": "Bearer ${jwt('service_role')}"}'`);
    expect(v).toEqual(expect.objectContaining({ kind: 'report', severity: 'critical' }));
  });

  it('drops a docs curl example whose header value is a placeholder, across lines', () => {
    const text = 'curl -X POST https://YOUR_PROJECT_REF.supabase.co/functions/v1/x \\\n  -H "Authorization: Bearer YOUR_ANON_KEY" \\\n  -d \'{}\'';
    expect(judgeGitleaksHit(hit('curl-auth-header', 'docs/api.md'), text).kind).toBe('placeholder');
    expect(judgeGitleaksHit(hit('curl-auth-header', 'src/pages/Docs.tsx'), '  -H "x-api-key: YOUR_API_KEY" \\').kind).toBe('placeholder');
    const snippet = 'const curl = `curl -X POST "${endpoint}" \\\\\n  -H "x-api-key: YOUR_API_KEY" \\\\\n  -H "Content-Type: application/json" \\\\';
    expect(judgeGitleaksHit(hit('curl-auth-header', 'src/pages/DocsApi.tsx'), snippet).kind).toBe('placeholder');
  });

  it('does not drop a curl example with a real-looking token just because another line has a variable', () => {
    const text = 'curl $BASE_URL/v1/me \\\n  -H "Authorization: Bearer 9f8e7d6c5b4a39281706f5e4d3c2b1a0Zx9Yw8Vu7T"';
    expect(judgeGitleaksHit(hit('curl-auth-header', 'scripts/call.sh'), text).kind).toBe('report');
  });

  it('reports a hit in test code that DeployReady does not confirm as a warning', () => {
    expect(judgeGitleaksHit(hit('stripe-access-token', 'tests/unit/pay.test.ts'), 'const k = "rk_" + "x";')).toEqual(expect.objectContaining({ kind: 'report', severity: 'warning', possible: true }));
  });

  it('gitleaksToFindings reads the line from disk and keeps 0.8.0 behaviour without a project path', () => {
    const root = tmp('v081-gl-');
    fs.writeFileSync(path.join(root, '.env'), `VITE_SUPABASE_ANON_KEY="${jwt('anon')}"\nSERVICE="${jwt('service_role')}"\n`);
    const hits: GitleaksHit[] = [{ ruleId: 'jwt', description: '', file: '.env', line: 1 }, { ruleId: 'jwt', description: '', file: '.env', line: 2 }];
    const now = gitleaksToFindings(hits, [], root);
    expect(now.map((f) => `${f.line}:${f.severity}`)).toEqual(['2:critical']);
    expect(gitleaksToFindings(hits, []).map((f) => f.severity)).toEqual(['critical', 'critical']);
  });
});

describe('0.8.1 verify never claims a fix when nothing changed', () => {
  it('treeFingerprint changes when a file changes and ignores DeployReady output', () => {
    const root = tmp('v081-fp-');
    fs.writeFileSync(path.join(root, 'a.js'), 'x');
    const a = treeFingerprint(root)!;
    fs.writeFileSync(path.join(root, 'deployready-report.json'), '{}');
    expect(treeFingerprint(root)!.hash).toBe(a.hash);
    fs.writeFileSync(path.join(root, 'a.js'), 'xy');
    expect(treeFingerprint(root)!.hash).not.toBe(a.hash);
  });

  it('CLI: an id shared by two findings is ambiguous, not silently the first one', () => {
    const root = tmp('v081-v-');
    const rep = path.join(root, 'r.json');
    fs.writeFileSync(rep, JSON.stringify({ startedAt: new Date().toISOString(), findings: [finding('a', 1, { rule: 'secret-in-git-history' }), finding('b', 2, { rule: 'secret-in-git-history' })] }));
    expect(loadOriginal(rep, 'abc123abc123').ambiguous).toBe(2);
    fs.writeFileSync(rep, JSON.stringify({ findings: [finding('a', 1)] }));
    expect(loadOriginal(rep, 'abc123abc123').finding?.file).toBe('a');
  });

  it('CLI: projectUnchangedSince is true only when no file is newer than the scan (the report file itself excluded)', () => {
    const root = tmp('v081-u-');
    fs.writeFileSync(path.join(root, 'a.js'), 'x');
    const past = Date.now() - 60_000;
    fs.utimesSync(path.join(root, 'a.js'), past / 1000, past / 1000);
    const rep = path.join(root, 'report.json');
    fs.writeFileSync(rep, '{}');
    expect(projectUnchangedSince(root, Date.now() - 1000, rep)).toBe(true);
    expect(projectUnchangedSince(root, Date.now() - 1000)).toBe(false);
    expect(projectUnchangedSince(root, undefined, rep)).toBe(false);
    expect(projectUnchangedSince(root, past - 60_000, rep)).toBe(false);
  });

  it('Verifier: dependency / engine findings get an honest message, not "AI-inferred"', async () => {
    const r = await Verifier.verify(finding('package.json', 1, { source: 'engine:npm-audit', rule: 'dependency-vulnerability' }), { target: tmp('v081-e-') });
    expect(r.status).toBe('inconclusive');
    expect(r.detail).toMatch(/npm-audit engine/);
    expect(r.detail).not.toMatch(/AI-inferred/);
  });

  it('MCP: a finding missing from the re-scan with no change is inconclusive, not fixed; after an edit it is fixed', async () => {
    const root = tmp('v081-mcp-');
    fs.writeFileSync(path.join(root, 'client.js'), "const https = require('https');\nmodule.exports = new https.Agent({ rejectUnauthorized: false });\n");
    fs.writeFileSync(path.join(root, 'package.json'), '{"name":"x"}');
    const t = new DeployReadyTools(root);
    const { findings } = await t.scan();
    const tls = findings.find((x) => x.rule === 'tls-verification-disabled')!;
    // A finding the re-scan will not produce (e.g. from a scanner with a different scope), with nothing changed on disk.
    const cache = (t as unknown as { cache: Map<string, { known: Map<string, Finding> }> }).cache.get(root)!;
    const ghost = { ...tls, id: 'ghost0000001', rule: 'weak-hash', file: 'other.js', evidence: 'md5' } as Finding;
    cache.known.set(ghost.id, ghost);
    const a = (await t.verifyAll()) as { results: Array<{ id: string; status: string; detail?: string }> };
    expect(a.results.find((r) => r.id === ghost.id)).toEqual(expect.objectContaining({ status: 'inconclusive' }));
    expect(a.results.find((r) => r.id === ghost.id)!.detail).toMatch(/Nothing in the project changed/);
    const v = await t.verify({ id: ghost.id });
    expect(v.status).toBe('inconclusive');
    fs.writeFileSync(path.join(root, 'client.js'), 'module.exports = {};\n');
    const b = (await t.verifyAll()) as { results: Array<{ id: string; status: string }> };
    expect(b.results.find((r) => r.id === tls.id)!.status).toBe('fixed');
  });
});
