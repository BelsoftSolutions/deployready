/**
 * Route discovery for tRPC procedures and query-parameter routes (0.8.2), and
 * the policy draft that uses them, so `policy init` covers aural-oss / zola
 * shaped apps without a hand-written policy.
 */
import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { CodeParser } from '../src/parser/CodeParser';
import { queryParamsIn } from '../src/parser/queryParams';
import { draftPolicy, parseRouteSpec, routeParams } from '../src/active/policy';
import { buildDraftPolicy } from '../src/active/policyInit';
import { authzSettings } from '../src/active/projectConfig';
import { resolveIdentities } from '../src/active/identities';
import { runAuthz, wrapBody, idKey } from '../src/active/authzEngine';
import { createActiveHttpAdapter } from '../src/active/httpAdapter';
import type { SafetyLevel } from '../src/active/safety';
import type { Route } from '../src/types';
import { startTrpcApp, TRPC_PROJECT, TRPC_TOKENS, type TrpcApp } from './helpers/trpcApp';

async function project(files: Record<string, string>): Promise<string> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'dr-trpc-'));
  for (const [rel, text] of Object.entries(files)) {
    await fs.mkdir(path.dirname(path.join(dir, rel)), { recursive: true });
    await fs.writeFile(path.join(dir, rel), text);
  }
  return dir;
}

let routes: Route[] = [];
let notes: string[] = [];
beforeAll(async () => {
  const dir = await project(TRPC_PROJECT);
  const graph = await CodeParser.analyze(dir);
  routes = graph.routes;
  notes = graph.discoveryNotes ?? [];
  await fs.rm(dir, { recursive: true, force: true });
});

describe('tRPC procedure discovery', () => {
  it('lists every procedure under the handler endpoint with the dotted router path', () => {
    const trpc = routes.filter((r) => r.source === 'trpc').map((r) => `${r.method} ${r.path}`).sort();
    expect(trpc).toEqual([
      'GET /api/trpc/admin.stats',
      'GET /api/trpc/session.getById',
      'GET /api/trpc/session.list',
      'POST /api/trpc/auth.login',
      'POST /api/trpc/session.create',
      'POST /api/trpc/session.remove',
      'POST /api/trpc/session.rename',
    ]);
    const byId = routes.find((r) => r.path === '/api/trpc/session.getById')!;
    expect(byId.trpc).toMatchObject({ procedure: 'session.getById', kind: 'query', input: ['id'], superjson: true, base: 'protectedProcedure' });
    expect(byId.guarded).toBe(true);
    expect(routes.find((r) => r.path === '/api/trpc/auth.login')!.guarded).toBe(false);
    expect(notes.some((n) => /tRPC: 7 procedure\(s\) found under \/api\/trpc/.test(n))).toBe(true);
  });

  it('is a no-op for a project that does not use tRPC (a plain express router({...}) object is not a tRPC router)', async () => {
    const dir = await project({
      'package.json': JSON.stringify({ name: 'x', dependencies: { express: '4' } }),
      'src/a.ts': 'const router = (o: object) => o;\nexport const r = router({ list: thing.query(() => 1) });\n',
    });
    const graph = await CodeParser.analyze(dir);
    await fs.rm(dir, { recursive: true, force: true });
    expect(graph.routes.some((r) => r.source === 'trpc')).toBe(false);
  });

  it('records the query parameters a handler reads', () => {
    const rl = routes.find((r) => r.path === '/api/rate-limits' && r.method === 'GET')!;
    expect(rl.queryParams).toEqual(['userId', 'verbose']);
    expect(queryParamsIn("const { ownerId, page = 1 } = req.query; const x = req.query.projectId; req.query['team_id']")).toEqual(expect.arrayContaining(['ownerId', 'page', 'projectId', 'team_id']));
    expect(queryParamsIn('request.args.get("account_id")')).toEqual(['account_id']);
  });
});

describe('policy draft from discovered tRPC and query-param routes', () => {
  it('drafts input templates, body-id writes, and excludes the catch-all and auth procedures', () => {
    const d = draftPolicy(routes);
    const session = d.resources.find((r) => r.name === 'session')!;
    expect(session.routes).toEqual(
      expect.arrayContaining([
        'GET /api/trpc/session.list',
        'GET /api/trpc/session.getById?input={"json":{"id":":id"}}',
        { route: 'POST /api/trpc/session.rename', idField: 'json.id', op: 'update' },
        { route: 'POST /api/trpc/session.remove', idField: 'json.id', op: 'delete' },
        // A create under a parent id is a create, not a body-id write on this record.
        'POST /api/trpc/session.create',
      ]),
    );
    expect(session.access).toEqual({ anonymous: 'none', user: 'own', admin: 'manage' });
    expect(d.resources.find((r) => r.name === 'admin')!.access.user).toBe('none');
    const excluded = d.excluded.map((e) => e.route);
    expect(excluded).toEqual(expect.arrayContaining(['POST /api/trpc/auth.login', 'GET /api/trpc/:trpc', 'POST /api/trpc/:trpc']));
    // Only id-like query params become bindings.
    expect(d.resources.find((r) => r.name === 'rate-limits')!.routes).toEqual(['GET /api/rate-limits?userId=:userId']);
  });

  it('the drafted routes parse back into policy routes the engine can fill', () => {
    const spec = parseRouteSpec('GET /api/trpc/session.getById?input={"json":{"id":":id"}}')!;
    expect(spec.path).toBe('/api/trpc/session.getById');
    expect(spec.query).toEqual({ input: '{"json":{"id":":id"}}' });
    expect(routeParams(spec)).toEqual(['id']);
    expect(routeParams(parseRouteSpec('GET /api/rate-limits?userId=:userId')!)).toEqual(['userId']);
    expect(wrapBody('json.id', { id: 1, title: 't' })).toEqual({ json: { id: 1, title: 't' } });
    expect(wrapBody('id', { id: 1 })).toEqual({ id: 1 });
    expect(idKey('json.chatId')).toBe('chatId');
    // The whole draft validates once a human confirms it.
    const p = buildDraftPolicy(routes, new Date('2026-12-07T00:00:00Z'));
    const s = authzSettings({ identities: [{ name: 'anonymous', role: 'anonymous' }], policy: { ...p, draft: false } }, 'test');
    expect(s.problems).toEqual([]);
  });
});

function config(): Record<string, unknown> {
  return {
    identities: [
      { name: 'anonymous', role: 'anonymous' },
      { name: 'alice', role: 'user', token: TRPC_TOKENS.alice, objects: { session: { id: 's_alice' } } },
      { name: 'bob', role: 'user', token: TRPC_TOKENS.bob, objects: { session: { id: 's_bob' } } },
    ],
    policy: {
      draft: false,
      resources: [
        {
          name: 'session',
          routes: ['GET /api/trpc/session.list', 'GET /api/trpc/session.getById?input={"json":{"id":":id"}}', { route: 'POST /api/trpc/session.rename', idField: 'json.id', op: 'update' }],
          access: { anonymous: 'none', user: 'own' },
        },
      ],
    },
  };
}

async function run(app: TrpcApp, level: SafetyLevel) {
  const s = authzSettings(config(), 'test');
  expect(s.problems).toEqual([]);
  const identities = await resolveIdentities(s.identities, {});
  return runAuthz({ policy: s.policy!, identities, routes: [], safetyLevel: level, maxRequests: 500, baseUrl: app.baseUrl }, createActiveHttpAdapter({ baseUrl: app.baseUrl, maxRequests: 500 }));
}

async function withApp<T>(vulnerable: boolean, fn: (app: TrpcApp) => Promise<T>): Promise<T> {
  const app = await startTrpcApp({ vulnerable });
  try {
    return await fn(app);
  } finally {
    await app.close();
  }
}

describe('active test of tRPC procedures (wire format, loopback)', () => {
  it('finds a cross-user read through the ?input= template at the default level, without writing', async () => {
    await withApp(true, async (app) => {
      const { matrix } = await run(app, 'read-only');
      const v = matrix.cells.find((c) => c.verdict === 'violation' && c.route.startsWith('GET /api/trpc/session.getById') && c.identity === 'alice' && c.target === 'bob');
      expect(v).toBeDefined();
      const sent = app.requests.find((r) => r.path === '/api/trpc/session.getById' && r.search.includes('s_bob'));
      expect(new URLSearchParams(sent!.search).get('input')).toBe('{"json":{"id":"s_bob"}}');
      expect(app.requests.every((r) => r.method === 'GET')).toBe(true);
      expect(app.sessions.get('s_bob')!.title).toBe('bob confidential interview notes');
    });
  });

  it('finds a cross-user tRPC mutation by body id ("json.id") at stateful, restores the value, and sees denials when fixed', async () => {
    await withApp(true, async (app) => {
      const { matrix } = await run(app, 'stateful');
      const w = matrix.cells.find((c) => c.verdict === 'violation' && c.route === 'POST /api/trpc/session.rename' && c.identity === 'alice' && c.target === 'bob');
      expect(w?.testClass).toBe('cross-write');
      const probe = app.requests.find((r) => r.method === 'POST' && JSON.stringify(r.body).includes('deployready-probe-'));
      expect(probe!.body).toEqual({ json: { id: expect.stringMatching(/^s_(?:alice|bob)$/), title: expect.stringMatching(/^deployready-probe-/) } });
      // Both seeded titles were restored by their owners after the probe.
      expect(app.sessions.get('s_bob')!.title).toBe('bob confidential interview notes');
      expect(app.sessions.get('s_alice')!.title).toBe('alice interview with candidate 7');
    });
    await withApp(false, async (app) => {
      const { matrix, findings } = await run(app, 'stateful');
      expect(findings).toEqual([]);
      const cells = matrix.cells.filter((c) => c.route === 'POST /api/trpc/session.rename' && c.identity !== 'anonymous' && c.target);
      expect(cells.length).toBe(2);
      expect(cells.every((c) => c.verdict === 'denied-as-expected')).toBe(true);
    });
  });
});
