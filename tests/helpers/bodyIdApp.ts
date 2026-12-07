/**
 * A real loopback API whose writes name the record in the JSON BODY, the
 * pattern the 0.8.1 pilot missed (expense.fyi PUT/DELETE /api/expenses with
 * { id }, zola-style POST /api/chats/delete with { chatId }):
 *
 *   GET    /api/expenses            the caller's own expenses (no item GET route)
 *   POST   /api/expenses            create { note, amount } -> { id }
 *   PUT    /api/expenses            { id, note, amount }  update
 *   DELETE /api/expenses            { id }                delete
 *   GET    /api/chats/:id           read one chat (owner only)
 *   POST   /api/chats               create { title } -> { ok: true } (no id in the answer)
 *   GET    /api/chats               the caller's own chats
 *   POST   /api/chats/delete        { chatId }            delete
 *
 * `arrayDeleteIds: true` makes DELETE /api/expenses read `{ id: [id] }` like
 * expense.fyi (Prisma `where: { id: id[0] }`) and answer 500 to a plain id.
 *
 * `vulnerable: true` drops the owner check on the writes only (reads stay
 * scoped), so any finding is a write-type IDOR and nothing else.
 */
import * as http from 'http';
import type { AddressInfo } from 'net';

export const BODY_TOKENS: Record<string, string> = { alice: 'tok-alice-b001', bob: 'tok-bob-b002' };

interface Row {
  id: string;
  owner: string;
  [k: string]: unknown;
}

export interface BodyIdApp {
  baseUrl: string;
  requests: { method: string; path: string; auth: string; body?: unknown }[];
  expenses: Map<string, Row>;
  chats: Map<string, Row>;
  close: () => Promise<void>;
}

export async function startBodyIdApp(opts: { vulnerable: boolean; arrayDeleteIds?: boolean }): Promise<BodyIdApp> {
  const expenses = new Map<string, Row>([
    ['e_alice', { id: 'e_alice', owner: 'alice', note: 'alice lunch receipt', amount: 12 }],
    ['e_bob', { id: 'e_bob', owner: 'bob', note: 'bob private hotel bill', amount: 480 }],
  ]);
  const chats = new Map<string, Row>([
    ['c_alice', { id: 'c_alice', owner: 'alice', title: 'alice chat' }],
    ['c_bob', { id: 'c_bob', owner: 'bob', title: 'bob secret chat' }],
  ]);
  let seq = 0;
  const requests: BodyIdApp['requests'] = [];
  const who = (auth: string | undefined): string | null => {
    const tok = (auth ?? '').replace(/^Bearer\s+/i, '');
    return Object.entries(BODY_TOKENS).find(([, t]) => t === tok)?.[0] ?? null;
  };
  const view = ({ owner: _o, ...rest }: Row) => rest;
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x');
      let body: Record<string, unknown> = {};
      try {
        body = raw ? (JSON.parse(raw) as Record<string, unknown>) : {};
      } catch {
        /* ignore */
      }
      requests.push({ method: req.method ?? 'GET', path: url.pathname, auth: req.headers.authorization ?? '', ...(raw ? { body } : {}) });
      const send = (status: number, data: unknown) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(data));
      };
      const user = who(req.headers.authorization);
      if (!user) return send(401, { error: 'login required' });
      const mayWrite = (row: Row | undefined) => row !== undefined && (opts.vulnerable || row.owner === user);
      const p = url.pathname;
      const m = req.method ?? 'GET';
      if (p === '/api/expenses') {
        if (m === 'GET') return send(200, { data: [...expenses.values()].filter((r) => r.owner === user).map(view) });
        if (m === 'POST') {
          const id = `e_${++seq}`;
          expenses.set(id, { id, owner: user, note: String(body.note ?? ''), amount: Number(body.amount ?? 0) });
          return send(201, { id });
        }
        if (m === 'DELETE' && opts.arrayDeleteIds && !Array.isArray(body.id)) return send(500, { error: 'Internal Server Error' });
        const row = expenses.get(String(m === 'DELETE' && opts.arrayDeleteIds ? (body.id as unknown[])[0] : body.id));
        if (!mayWrite(row)) return send(404, { error: 'not found' });
        if (m === 'PUT') {
          expenses.set(row!.id, { ...row!, note: String(body.note ?? row!.note), amount: Number(body.amount ?? row!.amount) });
          return send(200, { ok: true });
        }
        if (m === 'DELETE') {
          expenses.delete(row!.id);
          return send(200, { ok: true });
        }
      }
      if (p === '/api/chats' && m === 'GET') return send(200, [...chats.values()].filter((r) => r.owner === user).map(view));
      if (p === '/api/chats' && m === 'POST') {
        const id = `c_${++seq}`;
        chats.set(id, { id, owner: user, title: String(body.title ?? '') });
        return send(201, { ok: true });
      }
      if (p === '/api/chats/delete' && m === 'POST') {
        const row = chats.get(String(body.chatId));
        if (!mayWrite(row)) return send(404, { error: 'not found' });
        chats.delete(row!.id);
        return send(200, { ok: true });
      }
      const cm = /^\/api\/chats\/([^/]+)$/.exec(p);
      if (cm && m === 'GET') {
        const row = chats.get(cm[1]!);
        if (!row || row.owner !== user) return send(404, { error: 'not found' });
        return send(200, view(row));
      }
      return send(404, { error: 'no route' });
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as AddressInfo).port;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    requests,
    expenses,
    chats,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

export function bodyIdActiveConfig(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    identities: [
      { name: 'anonymous', role: 'anonymous' },
      { name: 'alice', role: 'user', token: BODY_TOKENS.alice, objects: { expenses: { id: 'e_alice' }, chats: { id: 'c_alice' } } },
      { name: 'bob', role: 'user', token: BODY_TOKENS.bob, objects: { expenses: { id: 'e_bob' }, chats: { id: 'c_bob' } } },
    ],
    policy: {
      draft: false,
      resources: [
        {
          name: 'expenses',
          routes: ['GET /api/expenses', 'POST /api/expenses', 'PUT /api/expenses', 'DELETE /api/expenses'],
          access: { anonymous: 'none', user: 'own' },
          body: { note: 'DeployReady test expense', amount: 1 },
        },
        {
          name: 'chats',
          routes: ['GET /api/chats', 'GET /api/chats/:id', 'POST /api/chats', { route: 'POST /api/chats/delete', idField: 'chatId' }],
          access: { anonymous: 'none', user: 'own' },
          body: { title: 'DeployReady test chat' },
        },
      ],
    },
    ...extra,
  };
}
