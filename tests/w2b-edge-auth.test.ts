import * as path from 'path';
import { detectGuards, isTokenGated, edgeAuthVerdict } from '../src/analysis/vuln/edgeAuth';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

const SVC = "const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n";

describe('edge function guard detector', () => {
  it('recognises getUser, getSession, secret-header compare', () => {
    expect(detectGuards('const { data } = await sb.auth.getUser();').user).toBe(true);
    expect(detectGuards('const { data } = await sb.auth.getSession();').user).toBe(true);
    const cmp = "if (req.headers.get('authorization') !== `Bearer ${Deno.env.get('CRON_SECRET')}`) return new Response('no', { status: 401 });";
    expect(detectGuards(cmp).any).toBe(true);
    expect(detectGuards("await fetch('https://x.example')").any).toBe(false);
  });
  it('recognises a share token with format check, lookup, expiry and revocation', () => {
    const ok = "const { token } = await req.json(); const TOKEN_RE = /^[A-Za-z0-9_-]{20,80}$/; if (!TOKEN_RE.test(token)) return r(); const { data: link } = await admin.from('links').select('*').eq('token', token).maybeSingle(); if (!link || link.revoked_at) return r(); if (isExpired(link.expires_at)) return r();";
    expect(isTokenGated(ok)).toBe(true);
    // lookup without any expiry / revocation is not enough
    expect(isTokenGated("const { token } = await req.json(); const TOKEN_RE = /^[a-z]{20,40}$/; TOKEN_RE.test(token); await admin.from('links').select('*').eq('token', token);")).toBe(false);
    // token is a constant, not request input
    expect(isTokenGated("const token = 'abc'; await admin.from('l').select().eq('token', token); const x = row.expires_at; row.revoked_at;")).toBe(false);
  });
});

describe('edge function verdicts', () => {
  const serve = (body: string): string => `Deno.serve(async (req) => { ${body} });`;
  it('unauthenticated proxy with env secrets that POSTs upstream is critical', () => {
    const v = edgeAuthVerdict('proxy-records', serve("const b = await req.json(); return fetch(Deno.env.get('UP_URL')!, { method: 'POST', headers: { Authorization: `Bearer ${Deno.env.get('UP_API_TOKEN')}` }, body: JSON.stringify(b) });"));
    expect(v).toMatchObject({ kind: 'no-auth', severity: 'critical', service: false });
  });
  it('read-only secret proxy is a warning', () => {
    expect(edgeAuthVerdict('lookup', serve("return fetch('https://x.example/a', { headers: { 'x-api-key': Deno.env.get('UP_API_KEY')! } });"))?.severity).toBe('warning');
  });
  it('token vending is critical; a user check clears it', () => {
    const src = serve("const r = await fetch('https://login.example.com/oauth2/token', { method: 'POST', body: new URLSearchParams({ client_secret: Deno.env.get('CLOUD_CLIENT_SECRET')!, grant_type: 'client_credentials' }) }); const j = await r.json(); return new Response(JSON.stringify({ access_token: j.access_token }));");
    expect(edgeAuthVerdict('issue-access-token', src)).toMatchObject({ kind: 'token-vending', severity: 'critical' });
    expect(edgeAuthVerdict('issue-access-token', src.replace('const r =', 'await sb.auth.getUser(); const r ='))).toBeNull();
  });
  it('the word "authenticated" in SQL text is not an auth check', () => {
    const src = SVC + "Deno.serve(async () => { await admin.rpc('exec', { sql: 'grant select on t to authenticated' }); return new Response('ok'); });";
    expect(edgeAuthVerdict('emergency-fix', src)?.severity).toBe('critical');
  });
  it('cron with a secret header is clean; without it stays critical', () => {
    const base = serve("await admin.from('t').delete().lt('d', 1); return new Response('ok');");
    expect(edgeAuthVerdict('nightly-rollup', SVC + base)?.severity).toBe('critical');
    expect(edgeAuthVerdict('nightly-rollup', SVC + "const k = Deno.env.get('CRON_SECRET'); " + serve("if (req.headers.get('x-cron-secret') !== k) return new Response('no', { status: 401 }); await admin.from('t').delete();"))).toBeNull();
  });
});

describe('fixtures through the detector', () => {
  const root = path.join(__dirname, '..', 'benchmark', 'corpus', 'supabase-deep');
  const rules = async (d: string): Promise<string[]> =>
    (await VulnerabilityDetector.scan(path.join(root, d))).filter((f) => /^edge-function/.test(f.rule)).map((f) => `${f.rule}:${f.severity}`);
  it('unauth proxy / token vendor / token-gated share / cron without secret', async () => {
    expect(await rules('w2b-unauth-proxy-fn-tp')).toEqual(['edge-function-no-auth:critical']);
    expect(await rules('w2b-token-vendor-tp')).toEqual(['edge-function-token-vending:critical']);
    expect(await rules('w2b-token-gated-share-tn')).toEqual(['edge-function-token-gated:info']);
    expect(await rules('w2b-cron-no-secret-tp')).toEqual(['edge-function-no-auth:critical']);
  });
});
