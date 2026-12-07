/**
 * Write-type IDOR with the record id in the JSON body (0.8.2).
 *
 * Safety contract under test:
 *   (a) at "stateful" on a disposable loopback target, a real cross-user write
 *       or delete by body id is reported, proven by the owner's read-back;
 *   (b) the write tests are REFUSED when the config does not declare
 *       disposableEnvironment, when the target is not loopback, and below
 *       the "stateful" level, and nothing is written;
 *   (c) read-only (the default) and controlled-active never mutate.
 */
import { startBodyIdApp, bodyIdActiveConfig, BODY_TOKENS, type BodyIdApp } from './helpers/bodyIdApp';
import { authzSettings } from '../src/active/projectConfig';
import { resolveIdentities } from '../src/active/identities';
import { planAuthz, previewAuthz, runAuthz, listItems, cloneForCreate } from '../src/active/authzEngine';
import { createActiveHttpAdapter } from '../src/active/httpAdapter';
import { assertSafetyAllowed, resolveActivePolicy, type SafetyLevel } from '../src/active/safety';
import type { HttpFn } from '../src/active/runner';

async function input(level: SafetyLevel, baseUrl: string, cfg = bodyIdActiveConfig()) {
  const s = authzSettings(cfg, 'test');
  expect(s.problems).toEqual([]);
  const identities = await resolveIdentities(s.identities, {});
  return { policy: s.policy!, identities, routes: [], safetyLevel: level, maxRequests: 2000, baseUrl };
}

async function run(app: BodyIdApp, level: SafetyLevel) {
  return runAuthz(await input(level, app.baseUrl), createActiveHttpAdapter({ baseUrl: app.baseUrl, maxRequests: 2000 }));
}

async function withApp<T>(vulnerable: boolean, fn: (app: BodyIdApp) => Promise<T>): Promise<T> {
  const app = await startBodyIdApp({ vulnerable });
  try {
    return await fn(app);
  } finally {
    await app.close();
  }
}

const mutating = (app: BodyIdApp) => app.requests.filter((r) => r.method !== 'GET' && r.method !== 'HEAD');

describe('write-type IDOR (id in the body): detection at "stateful"', () => {
  it('(a) reports a cross-user update and delete by body id, proven by the owner reading back', async () => {
    await withApp(true, async (app) => {
      const { matrix, findings } = await run(app, 'stateful');
      const v = matrix.cells.filter((c) => c.verdict === 'violation');
      const put = v.find((c) => c.route === 'PUT /api/expenses' && c.identity === 'alice' && c.target === 'bob');
      const del = v.find((c) => c.route === 'DELETE /api/expenses' && c.identity === 'alice' && c.target === 'bob');
      const postDel = v.find((c) => c.route === 'POST /api/chats/delete' && c.identity === 'alice' && c.target === 'bob');
      expect(put?.testClass).toBe('cross-write');
      expect(del?.testClass).toBe('cross-delete');
      expect(postDel?.testClass).toBe('cross-delete');
      expect(put!.statement).toMatch(/could change expenses of "bob".*request body \("id"\)/);
      expect(postDel!.statement).toMatch(/could delete chats of "bob".*request body \("chatId"\)/);
      expect(new Set(findings.map((f) => f.rule))).toEqual(new Set(['authz-unauthorized-write']));
      // Bob's seeded expense was restored after the probe, and seeded records were never deleted.
      expect(app.expenses.get('e_bob')!.note).toBe('bob private hotel bill');
      expect(app.chats.has('c_bob')).toBe(true);
      expect(app.expenses.has('e_bob')).toBe(true);
      // Deletes only ever named records created for the test.
      const deleted = mutating(app).filter((r) => r.method === 'DELETE' || r.path === '/api/chats/delete').map((r) => JSON.stringify(r.body));
      for (const b of deleted) expect(b).not.toMatch(/e_alice|e_bob|c_alice|c_bob/);
      // Anonymous is refused (401) and that is a denial, not a finding.
      expect(v.every((c) => c.identity !== 'anonymous')).toBe(true);
      // Never a credential in the report.
      const text = JSON.stringify({ matrix, findings });
      for (const t of Object.values(BODY_TOKENS)) expect(text).not.toContain(t);
    });
  });

  it('a correctly scoped app yields denials only, and the test records are cleaned up', async () => {
    await withApp(false, async (app) => {
      const { matrix, findings } = await run(app, 'stateful');
      expect(findings).toEqual([]);
      expect(matrix.summary.violation).toBe(0);
      const body = matrix.cells.filter((c) => ['PUT /api/expenses', 'DELETE /api/expenses', 'POST /api/chats/delete'].includes(c.route) && c.identity !== 'anonymous');
      expect(body.length).toBe(6);
      expect(body.every((c) => c.verdict === 'denied-as-expected')).toBe(true);
      // Every record the delete tests created was deleted again by its owner (expenses has no
      // item GET, so the separate mass-create test does not run there and only seeded rows remain).
      expect([...app.expenses.keys()].sort()).toEqual(['e_alice', 'e_bob']);
      expect(app.chats.has('c_alice') && app.chats.has('c_bob')).toBe(true);
    });
  });
});

describe('write-type IDOR: safety gates', () => {
  it('(b) the orchestrator gate refuses "stateful" without disposableEnvironment, and on a non-loopback host', () => {
    const cfg = (disposable: boolean) => ({ active: { safetyLevel: 'stateful', ...(disposable ? { disposableEnvironment: true } : {}) } });
    expect(() => assertSafetyAllowed(resolveActivePolicy(cfg(false) as never), 'http://127.0.0.1:3000', [])).toThrow(/disposableEnvironment/);
    expect(() => assertSafetyAllowed(resolveActivePolicy(cfg(true) as never), 'https://app.example.com', [])).toThrow(/Refusing the "stateful"/);
    expect(() => assertSafetyAllowed(resolveActivePolicy(cfg(true) as never), 'http://127.0.0.1:3000', [])).not.toThrow();
  });

  it('(b) even on a declared-owned remote host, body-id writes are never planned (loopback only)', async () => {
    const sent: string[] = [];
    const fake: HttpFn = async (req) => {
      sent.push(req.method);
      return { status: 200, bodyText: '[]' };
    };
    const inp = await input('stateful', 'https://staging.example.com');
    const plan = planAuthz(inp);
    const body = plan.cells.filter((c) => ['PUT /api/expenses', 'DELETE /api/expenses', 'POST /api/chats/delete'].includes(c.route) && c.identity !== 'anonymous');
    expect(body.length).toBeGreaterThan(0);
    expect(body.every((c) => c.verdict === 'untested' && /loopback/.test(c.reason))).toBe(true);
    await runAuthz(inp, fake);
    expect(sent.filter((m) => m === 'PUT' || m === 'DELETE')).toEqual([]);
  });

  it.each(['passive', 'read-only', 'controlled-active'] as SafetyLevel[])('(b/c) at "%s" nothing is written and the write cells say why', async (level) => {
    await withApp(true, async (app) => {
      const before = JSON.stringify([...app.expenses.values(), ...app.chats.values()]);
      const { matrix, findings } = await run(app, level);
      expect(mutating(app)).toEqual([]);
      expect(findings).toEqual([]);
      expect(JSON.stringify([...app.expenses.values(), ...app.chats.values()])).toBe(before);
      const writes = matrix.cells.filter((c) => ['PUT /api/expenses', 'DELETE /api/expenses', 'POST /api/chats/delete'].includes(c.route));
      expect(writes.length).toBeGreaterThan(0);
      expect(writes.every((c) => c.verdict === 'untested' && /stateful|passive/.test(c.reason))).toBe(true);
    });
  });

  it('(c) the default level (no --safety-level) is read-only and sends no write', async () => {
    expect(resolveActivePolicy({} as never).safetyLevel).toBe('read-only');
    await withApp(true, async (app) => {
      await run(app, resolveActivePolicy({} as never).safetyLevel);
      expect(mutating(app)).toEqual([]);
    });
  });

  it('the dry run plans the body-id cases at stateful and sends nothing', async () => {
    await withApp(true, async (app) => {
      const dry = previewAuthz(await input('stateful', app.baseUrl));
      expect(app.requests).toEqual([]);
      expect(dry.lines.join('\n')).toMatch(/\[cross-delete\] alice \(user\) → bob's record: POST \/api\/chats\/delete/);
    });
  });

  it('a delete needs a create route: without one it is untested, never aimed at a seeded record', async () => {
    const cfg = bodyIdActiveConfig();
    const res = (cfg.policy as { resources: { name: string; routes: unknown[] }[] }).resources[0]!;
    res.routes = ['GET /api/expenses', 'DELETE /api/expenses'];
    const plan = planAuthz(await input('stateful', 'http://127.0.0.1:1', cfg));
    const cells = plan.cells.filter((c) => c.route === 'DELETE /api/expenses' && c.identity === 'alice');
    expect(cells.every((c) => c.verdict === 'untested' && /created for the test/.test(c.reason))).toBe(true);
    expect(plan.cases.some((c) => c.route.label === 'DELETE /api/expenses')).toBe(false);
  });
});

describe('write-type IDOR helpers', () => {
  it('finds the records in common list envelopes', () => {
    expect(listItems([{ id: 1 }])).toEqual([{ id: 1 }]);
    expect(listItems({ data: [{ id: 1 }] })).toEqual([{ id: 1 }]);
    expect(listItems({ expenses: [{ id: 2 }], total: 1 })).toEqual([{ id: 2 }]);
    expect(listItems({ data: { items: [{ id: 3 }] } })).toEqual([{ id: 3 }]);
    expect(listItems({ a: [1], b: [2] })).toBeNull();
  });

  it('copies only client fields when it must build a create body from the owner\'s record', () => {
    const out = cloneForCreate({ id: 'x', user_id: 'u', owner: 'bob', created_at: 't', role: 'admin', note: 'n', amount: 5, tags: ['a'] }, 'id');
    expect(Object.keys(out).sort()).toEqual(['amount', 'note']);
    expect(out.note).toMatch(/^deployready-test-/);
  });
});

describe('write-type IDOR (id in the body): a request the app did not understand is never "denied"', () => {
  async function runCfg(app: BodyIdApp, cfg: Record<string, unknown>) {
    return runAuthz(await input('stateful', app.baseUrl, cfg), createActiveHttpAdapter({ baseUrl: app.baseUrl, maxRequests: 2000 }));
  }
  const arrayCfg = () => {
    const cfg = bodyIdActiveConfig() as { policy: { resources: { routes: unknown[] }[] } };
    cfg.policy.resources[0]!.routes = ['GET /api/expenses', 'POST /api/expenses', 'PUT /api/expenses', { route: 'DELETE /api/expenses', idField: 'id[]' }];
    return cfg as unknown as Record<string, unknown>;
  };

  it('a 500 for the wrong body shape is inconclusive (not a false "safe"), and the left-over test record is named', async () => {
    const app = await startBodyIdApp({ vulnerable: true, arrayDeleteIds: true });
    try {
      const { matrix } = await runCfg(app, bodyIdActiveConfig());
      const del = matrix.cells.filter((c) => c.route === 'DELETE /api/expenses' && c.identity !== 'anonymous');
      expect(del.length).toBe(2);
      for (const c of del) {
        expect(c.verdict).toBe('inconclusive');
        expect(c.reason).toMatch(/HTTP 500: the server did not accept the delete request.*"id\[\]" sends an array/);
        expect(c.reason).toMatch(/could not be removed by its owner \(HTTP 500\); delete it by hand/);
      }
    } finally {
      await app.close();
    }
  });

  it('idField "id[]" sends the id as an array: the cross-user delete is caught, and a scoped app is denied', async () => {
    const vuln = await startBodyIdApp({ vulnerable: true, arrayDeleteIds: true });
    try {
      const { matrix } = await runCfg(vuln, arrayCfg());
      const del = matrix.cells.filter((c) => c.route === 'DELETE /api/expenses' && c.identity !== 'anonymous');
      expect(del.map((c) => c.verdict)).toEqual(['violation', 'violation']);
      expect(vuln.requests.filter((r) => r.method === 'DELETE').every((r) => Array.isArray((r.body as { id?: unknown }).id))).toBe(true);
      expect(vuln.expenses.has('e_alice') && vuln.expenses.has('e_bob')).toBe(true);
    } finally {
      await vuln.close();
    }
    const safe = await startBodyIdApp({ vulnerable: false, arrayDeleteIds: true });
    try {
      const { matrix } = await runCfg(safe, arrayCfg());
      const del = matrix.cells.filter((c) => c.route === 'DELETE /api/expenses' && c.identity !== 'anonymous');
      expect(del.map((c) => c.verdict)).toEqual(['denied-as-expected', 'denied-as-expected']);
      // The owner's cleanup used the same array shape, so no test record is left behind.
      expect([...safe.expenses.keys()].sort()).toEqual(['e_alice', 'e_bob']);
    } finally {
      await safe.close();
    }
  });
});
