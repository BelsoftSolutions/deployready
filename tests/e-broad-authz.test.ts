import * as http from 'http';
import type { AddressInfo } from 'net';
import { runActiveScan } from '../src/active/runner';
import { createActiveHttpAdapter } from '../src/active/httpAdapter';
import { isAdminRoute, roleKnowledge, hasData, BROAD_AUTHZ_CHECKS } from '../src/active/broadAuthz';

const seg = (o: object) => Buffer.from(JSON.stringify(o), 'utf8').toString('base64url');
const jwt = (claims: object) => `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg(claims)}.sig`;
const alice = jwt({ sub: 1, role: 'user' });
const bob = jwt({ sub: 2, role: 'user' });
const aliceNoRole = jwt({ sub: 1 });
const root = jwt({ sub: 3, role: 'admin' });

const users = [{ id: 1, email: 'alice@example.test', role: 'user' }, { id: 3, email: 'root@example.test', role: 'admin' }];
const notes = [{ id: 1, owner: 1, text: 'alice private' }, { id: 2, owner: 2, text: 'bob private' }];
const products = [{ id: 1, name: 'widget', createdBy: 7 }, { id: 2, name: 'gadget', createdBy: 8 }];

function claimsOf(req: http.IncomingMessage): Record<string, any> | null {
  const t = (req.headers.authorization ?? '').replace('Bearer ', '');
  const p = t.split('.')[1];
  return p ? JSON.parse(Buffer.from(p, 'base64url').toString()) : null;
}

/** `scoped` filters lists by caller; `adminGuard` answers 403 to non-admins. Public lists need no auth. */
function startApp(opts: { scoped: boolean; adminGuard: boolean }): Promise<http.Server> {
  const srv = http.createServer((req, res) => {
    const c = claimsOf(req);
    const send = (status: number, body: unknown) => { res.statusCode = status; res.setHeader('content-type', 'application/json'); res.end(JSON.stringify(body)); };
    const path = (req.url ?? '').split('?')[0];
    if (req.method !== 'GET') return send(405, {});
    if (path === '/api/products') return send(200, products);
    if (!c) return send(401, { error: 'unauthorized' });
    if (path === '/api/notes') return send(200, opts.scoped ? notes.filter((n) => n.owner === c.sub) : notes);
    if (path === '/api/admin/users') return opts.adminGuard && c.role !== 'admin' ? send(403, { error: 'forbidden' }) : send(200, users);
    return send(404, { error: 'nf' });
  });
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv)));
}

async function scan(opts: { scoped: boolean; adminGuard: boolean }, token: string, tokenB?: string, paths = ['/api/notes', '/api/admin/users', '/api/products']) {
  const srv = await startApp(opts);
  try {
    const baseUrl = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const obs: any[] = [];
    const findings = await runActiveScan(
      { token, tokenB, baseUrl, requests: paths.map((path) => ({ method: 'GET', path })), onObserve: (o) => obs.push(o) },
      createActiveHttpAdapter({ baseUrl }),
    );
    return { findings, obs };
  } finally {
    srv.close();
  }
}

describe('e: function-level-authz (admin route open to a normal user)', () => {
  it('tp: reports critical when a user role claim reaches the admin route and anonymous is denied', async () => {
    const { findings } = await scan({ scoped: true, adminGuard: false }, alice);
    const f = findings.find((x) => x.rule === 'function-level-authz');
    expect(f).toMatchObject({ severity: 'critical', endpoint: '/api/admin/users', cwe: 'CWE-285', owasp: 'A01:2025' });
    expect(f!.proof!.request).toContain('$TOKEN');
    expect(f!.proof!.request).not.toContain(alice);
    expect(f!.proof!.response).not.toContain('alice@example.test');
  });

  it('tp: an unknown role is a warning to review, not a violation', async () => {
    const { findings } = await scan({ scoped: true, adminGuard: false }, aliceNoRole);
    expect(findings.find((x) => x.rule === 'function-level-authz')).toMatchObject({ severity: 'warning' });
  });

  it('tn: the route answers 403 to users', async () => {
    const { findings } = await scan({ scoped: true, adminGuard: true }, alice);
    expect(findings.some((x) => x.rule === 'function-level-authz')).toBe(false);
  });

  it('tn: an admin token on the admin route is expected', async () => {
    const { findings } = await scan({ scoped: true, adminGuard: false }, root);
    expect(findings.some((x) => x.rule === 'function-level-authz')).toBe(false);
  });

  it('tn: only GET is ever sent', async () => {
    const methods: string[] = [];
    const srv = http.createServer((req, res) => { methods.push(req.method!); res.end('[]'); });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const baseUrl = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    await runActiveScan({ token: alice, baseUrl, requests: [{ method: 'GET', path: '/api/admin/x' }] }, createActiveHttpAdapter({ baseUrl }));
    srv.close();
    expect(new Set(methods)).toEqual(new Set(['GET']));
  });

  it('helpers', () => {
    expect(isAdminRoute('/api/admin/users')).toBe(true);
    expect(isAdminRoute('/dashboard/admin/stats')).toBe(true);
    expect(isAdminRoute('/api/administrators-guide')).toBe(false);
    expect(isAdminRoute('/api/users')).toBe(false);
    expect(roleKnowledge({ role: 'user' })).toBe('non-admin');
    expect(roleKnowledge({ roles: ['viewer', 'Admin'] })).toBe('admin');
    expect(roleKnowledge({ scope: 'read write' })).toBe('non-admin');
    expect(roleKnowledge({ is_admin: false })).toBe('non-admin');
    expect(roleKnowledge({ isAdmin: true })).toBe('admin');
    expect(roleKnowledge({ sub: 1 })).toBe('unknown');
    expect(hasData('[]')).toBe(false);
    expect(hasData('{"error":"nope"}')).toBe(false);
    expect(hasData('<html>' + 'x'.repeat(300))).toBe(false);
    expect(hasData('[{"id":1}]')).toBe(true);
  });
});

describe('e: unscoped-list (list returns other users records)', () => {
  it('tp: alice receives bob\'s note, proof is masked', async () => {
    const { findings } = await scan({ scoped: false, adminGuard: true }, alice, bob);
    const f = findings.find((x) => x.rule === 'unscoped-list');
    expect(f).toMatchObject({ severity: 'critical', endpoint: '/api/notes', cwe: 'CWE-639' });
    expect(f!.proof!.response).not.toContain('bob private');
    expect(f!.description).toMatch(/1 record/);
  });

  it('tn: a list scoped to the caller', async () => {
    const { findings } = await scan({ scoped: true, adminGuard: true }, alice, bob);
    expect(findings.some((x) => x.rule === 'unscoped-list')).toBe(false);
  });

  it('tn: a public list whose records carry a creator field is not reported', async () => {
    const { findings } = await scan({ scoped: true, adminGuard: true }, alice, jwt({ sub: 7, role: 'user' }), ['/api/products']);
    expect(findings.some((x) => x.rule === 'unscoped-list')).toBe(false);
  });

  it('tn: records without any owner field', async () => {
    const srv = http.createServer((_q, res) => { res.setHeader('content-type', 'application/json'); res.end(JSON.stringify([{ id: 1, name: 'a' }, { id: 2, name: 'b' }])); });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const baseUrl = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
    const obs: any[] = [];
    const f = await runActiveScan({ token: alice, tokenB: bob, baseUrl, requests: [{ method: 'GET', path: '/api/things' }], onObserve: (o) => obs.push(o) }, createActiveHttpAdapter({ baseUrl }));
    srv.close();
    expect(f.some((x) => x.rule === 'unscoped-list')).toBe(false);
    expect(obs.find((o) => o.kind === 'check' && o.check === 'unscoped-list')).toMatchObject({ status: 'untested' });
  });

  it('without a second token the check is untested with a reason', async () => {
    const { findings, obs } = await scan({ scoped: false, adminGuard: true }, alice);
    expect(findings.some((x) => x.rule === 'unscoped-list')).toBe(false);
    expect(obs.find((o) => o.kind === 'check' && o.check === 'unscoped-list' && o.endpoint === '/api/notes')).toMatchObject({ status: 'untested', reason: expect.stringContaining('second token') });
  });

  it('the coverage list names both checks', () => {
    expect(BROAD_AUTHZ_CHECKS.map((c) => c.rule)).toEqual(['function-level-authz', 'unscoped-list']);
  });
});
