import * as fs from 'fs';
import * as http from 'http';
import * as path from 'path';
import { runSupabase, supabaseCoverage } from '../src/supabase';
import { fetchDeployedFunctions, jwtDriftFindings, parseDeployedFunctions } from '../src/supabase/jwtDrift';
import { parseFunctionsToml } from '../src/supabase/edgeFunctions';

const FIX = path.join(__dirname, 'fixtures', 'jwt-drift');
const cassette = JSON.parse(fs.readFileSync(path.join(FIX, 'cassette.json'), 'utf8')) as { request: { method: string; path: string }; response: { status: number; body: unknown } };
const FAKE_TOKEN = 'sbp_' + '0'.repeat(8) + 'fake';

function serve(): Promise<{ origin: string; seen: { auth?: string; path?: string }; close: () => Promise<void> }> {
  const seen: { auth?: string; path?: string } = {};
  const server = http.createServer((req, res) => {
    seen.auth = req.headers.authorization;
    seen.path = req.url;
    if (req.method === cassette.request.method && req.url === cassette.request.path) {
      res.writeHead(cassette.response.status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(cassette.response.body));
    } else {
      res.writeHead(404);
      res.end('{}');
    }
  });
  return new Promise((resolve) =>
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as { port: number }).port;
      resolve({ origin: `http://127.0.0.1:${port}`, seen, close: () => new Promise((r) => server.close(() => r())) });
    }),
  );
}

describe('JWT drift', () => {
  it('parses the Management API shape, a wrapped list and a slug map', () => {
    expect(parseDeployedFunctions(cassette.response.body).map((f) => [f.slug, f.verifyJwt])).toEqual([['send-report', false], ['list-items', false], ['stays-on', true]]);
    expect(parseDeployedFunctions({ functions: [{ slug: 'a', verify_jwt: false }] })).toEqual([{ slug: 'a', verifyJwt: false }]);
    expect(parseDeployedFunctions({ a: false })).toEqual([{ slug: 'a', verifyJwt: false }]);
  });

  it('one finding per function deployed weaker than the repo (config true or silent); repo-false is not drift', () => {
    const cfg = parseFunctionsToml('[functions.send-report]\nverify_jwt = true\n[functions.open-by-design]\nverify_jwt = false\n');
    const f = jwtDriftFindings('supabase/config.toml', cfg, parseDeployedFunctions([{ slug: 'send-report', verify_jwt: false }, { slug: 'list-items', verify_jwt: false }, { slug: 'open-by-design', verify_jwt: false }, { slug: 'ok', verify_jwt: true }]), 'test');
    expect(f.map((x) => x.title.match(/"([^"]+)"/)![1]).sort()).toEqual(['list-items', 'send-report']);
    expect(f.every((x) => x.rule === 'supabase-jwt-drift')).toBe(true);
  });

  it('contract: the client asks the Management API with the bearer token (recorded cassette, local mock server)', async () => {
    const srv = await serve();
    try {
      const out = await fetchDeployedFunctions('abcdefghijklmnopqrst', FAKE_TOKEN, { origin: srv.origin });
      expect(out).toHaveLength(3);
      expect(srv.seen.path).toBe(cassette.request.path);
      expect(srv.seen.auth).toBe(`Bearer ${FAKE_TOKEN}`);
    } finally {
      await srv.close();
    }
  });

  it('end to end through the API path with no service-role key; coverage is honest about schema drift', async () => {
    const srv = await serve();
    try {
      const res = await runSupabase(FIX, { deployedFunctions: true, accessToken: FAKE_TOKEN, url: 'https://abcdefghijklmnopqrst.supabase.co' }, { env: {}, managementOrigin: srv.origin });
      expect((res.driftFindings ?? []).map((f) => f.rule)).toEqual(['supabase-jwt-drift', 'supabase-jwt-drift']);
      const cov = supabaseCoverage(res, false, false);
      expect(cov.drift.state).toBe('passed');
      expect(cov.drift.reason).toMatch(/Schema drift .* not run/);
    } finally {
      await srv.close();
    }
  });

  it('CI path: a recorded export (explicit file or deployed-functions.json) needs no token and no network', async () => {
    const a = await runSupabase(FIX, { deployedFunctions: 'deployed-functions.json' }, { env: {} });
    const b = await runSupabase(FIX, {}, { env: {} });
    for (const r of [a, b]) expect((r.driftFindings ?? []).map((f) => f.title.match(/"([^"]+)"/)![1]).sort()).toEqual(['list-items', 'send-report']);
  });

  it('untested (not passed) without a token or ref; failed on a refused token', async () => {
    const r = await runSupabase(FIX.replace('jwt-drift', '../fixtures'), { deployedFunctions: true }, { env: {} });
    expect(r.jwtDrift?.state).toBe('untested');
    const srv = await serve();
    try {
      const bad = await runSupabase(FIX, { deployedFunctions: true, accessToken: FAKE_TOKEN, url: 'https://zzzzzzzzzzzzzzzzzzzz.supabase.co' }, { env: {}, managementOrigin: srv.origin });
      expect(bad.jwtDrift?.state).toBe('failed');
    } finally {
      await srv.close();
    }
  });
});
