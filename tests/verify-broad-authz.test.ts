import * as http from 'http';
import { AddressInfo } from 'net';
import { Verifier } from '../src/core/Verifier';
import type { Finding, Route } from '../src/types';

const b64 = (o: object): string => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (claims: object): string => `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(claims)}.sig`;
const ALICE = jwt({ sub: 1, role: 'user' });
const BOB = jwt({ sub: 2, role: 'user' });

/** A small app whose admin route and list can be switched between vulnerable and fixed. */
async function app(state: { fixed: boolean }): Promise<{ baseUrl: string; close: () => Promise<void> }> {
  const notes = [{ id: 1, owner: 1, text: 'a' }, { id: 2, owner: 2, text: 'b' }];
  const server = http.createServer((req, res) => {
    const auth = req.headers.authorization ?? '';
    const sub = auth === `Bearer ${ALICE}` ? 1 : auth === `Bearer ${BOB}` ? 2 : 0;
    const send = (s: number, body: unknown): void => { res.writeHead(s, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)); };
    if (!sub) return send(401, { error: 'unauthorized' });
    if (req.url === '/api/admin/users') return state.fixed ? send(403, { error: 'forbidden' }) : send(200, [{ id: 1, name: 'alice' }, { id: 2, name: 'bob' }]);
    if (req.url === '/api/notes') return send(200, state.fixed ? notes.filter((n) => n.owner === sub) : notes);
    return send(404, {});
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  return { baseUrl: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, close: () => new Promise((r) => server.close(() => r())) };
}

const routes: Route[] = [
  { method: 'GET', path: '/api/admin/users', file: 'server.js', guarded: true },
  { method: 'GET', path: '/api/notes', file: 'server.js', guarded: true },
];
const finding = (rule: string, endpoint: string): Finding =>
  ({ id: rule, rule, title: rule, severity: 'critical', category: 'security', source: 'dynamic', endpoint, description: '', recommendation: '' }) as Finding;

describe.each(['function-level-authz:/api/admin/users', 'unscoped-list:/api/notes'])('verify %s', (spec) => {
  const [rule, endpoint] = spec.split(':') as [string, string];

  it('still-present while vulnerable, fixed once the app enforces access', async () => {
    const state = { fixed: false };
    const a = await app(state);
    try {
      const ctx = { target: process.cwd(), active: { baseUrl: a.baseUrl, routes, token: ALICE, tokenB: BOB } };
      expect((await Verifier.verify(finding(rule, endpoint), ctx)).status).toBe('still-present');
      state.fixed = true;
      const res = await Verifier.verify(finding(rule, endpoint), ctx);
      expect(res.status + ' ' + res.detail).toMatch(/^fixed/);
    } finally {
      await a.close();
    }
  });
});
