import { runActiveScan, type ActiveResponse, type HttpFn } from '../src/active/runner';
import { decodeJwt } from '../src/active/jwt';
import { buildActiveRequests } from '../src/active/requestPlan';
import type { HttpRequestSpec } from '../src/active/types';
import { checkFindings, type BenchCase, type FindingExpectation } from './core';

interface ActiveCaseDef {
  id: string;
  description: string;
  knownGap?: string;
  token: string;
  tokenB?: string;
  requests: HttpRequestSpec[];
  app: HttpFn;
  expected: FindingExpectation[];
}

const VALID_SIGNATURE = 'fakeSignature';

function segment(o: object): string {
  return Buffer.from(JSON.stringify(o), 'utf8').toString('base64url');
}

function jwt(claims: object): string {
  return `${segment({ alg: 'HS256', typ: 'JWT' })}.${segment(claims)}.${VALID_SIGNATURE}`;
}

/** The caller's claims, or null when the app would answer 401. */
function authenticate(headers: Record<string, string>, verifySignature: boolean): Record<string, unknown> | null {
  const decoded = decodeJwt((headers.Authorization ?? '').replace('Bearer ', ''));
  if (!decoded) return null;
  if (verifySignature && (decoded.header.alg === 'none' || decoded.signature !== VALID_SIGNATURE)) return null;
  return decoded.payload;
}

const json = (status: number, body: object): ActiveResponse => ({ status, bodyText: JSON.stringify(body) });
const UNAUTHORIZED = json(401, { error: 'unauthorized' });
const FORBIDDEN = json(403, { error: 'forbidden' });
const NOT_FOUND = json(404, { error: 'not found' });

/** Build requests the way a real scan does: route paths go through requestPlan with the acting identity's claims. */
function plan(token: string, ...routePaths: string[]): HttpRequestSpec[] {
  const claims = decodeJwt(token)?.payload ?? {};
  const routes = routePaths.map((path) => ({ method: 'GET', path, file: 'benchmark', guarded: false }));
  return buildActiveRequests(routes, claims);
}

const publicApp: HttpFn = async () => json(200, { ok: true });

const lenientAuthApp: HttpFn = async (req) => (authenticate(req.headers, false) ? json(200, { me: 'ok' }) : UNAUTHORIZED);

const strictAuthApp: HttpFn = async (req) => (authenticate(req.headers, true) ? json(200, { me: 'ok' }) : UNAUTHORIZED);

const publicPlus =
  (protectedApp: HttpFn): HttpFn =>
  async (req) =>
    req.path === '/api/public' ? json(200, { ok: true }) : protectedApp(req);

const publicThenSecure = (token: string): HttpRequestSpec[] => plan(token, '/api/public', '/api/secure');

const userIdOf = (path: string): string | null => /^\/(?:api\/)?users\/([^/]+)$/.exec(path)?.[1] ?? null;
const orgIdOf = (path: string): string | null => /^\/orgs\/([^/]+)\/projects$/.exec(path)?.[1] ?? null;

const usersEchoApp: HttpFn = async (req) => {
  if (!authenticate(req.headers, true)) return UNAUTHORIZED;
  const id = userIdOf(req.path);
  return id === null ? NOT_FOUND : json(200, { id, name: `user ${id}` });
};

const usersNoEchoApp: HttpFn = async (req) => {
  if (!authenticate(req.headers, true)) return UNAUTHORIZED;
  const id = userIdOf(req.path);
  if (id === '1') return json(200, { name: 'Alice', email: 'alice@example.test' });
  if (id === '2') return json(200, { name: 'Bob', email: 'bob@example.test' });
  return NOT_FOUND;
};

const usersIsolatedApp =
  (denied: ActiveResponse): HttpFn =>
  async (req) => {
    const claims = authenticate(req.headers, true);
    if (!claims) return UNAUTHORIZED;
    const id = userIdOf(req.path);
    if (id === null) return NOT_FOUND;
    return id === String(claims.sub) ? json(200, { id, name: `user ${id}` }) : denied;
  };

const productsPublicApp: HttpFn = async (req) => {
  const id = /^\/api\/products\/([^/]+)$/.exec(req.path)?.[1];
  return id ? json(200, { id, name: 'widget' }) : NOT_FOUND;
};

const orgsLeakyApp: HttpFn = async (req) => {
  if (!authenticate(req.headers, true)) return UNAUTHORIZED;
  const org = orgIdOf(req.path);
  return org === null ? NOT_FOUND : json(200, { orgId: org, projects: ['alpha'] });
};

const orgsIsolatedApp: HttpFn = async (req) => {
  const claims = authenticate(req.headers, true);
  if (!claims) return UNAUTHORIZED;
  const org = orgIdOf(req.path);
  if (org === null) return NOT_FOUND;
  return org === String(claims.org_id) ? json(200, { orgId: org, projects: ['alpha'] }) : FORBIDDEN;
};

const profileLeakyApp: HttpFn = async (req) => {
  const claims = authenticate(req.headers, true);
  if (!claims) return UNAUTHORIZED;
  return json(200, { org_id: req.query?.org_id ?? claims.org_id, data: 'tenant data' });
};


/** Policy-free checks (0.7): admin route open to a normal user, list not scoped to the caller. */
const tokenUserRole = jwt({ sub: '1', role: 'user' });
const tokenUserRoleB = jwt({ sub: '2', role: 'user' });
const tokenAdminRole = jwt({ sub: '9', role: 'admin' });
const ADMIN_USERS = [{ id: '1', email: 'alice@example.test' }, { id: '9', email: 'root@example.test' }];
const adminApp =
  (guard: boolean): HttpFn =>
  async (req) => {
    const claims = authenticate(req.headers, true);
    if (!claims) return UNAUTHORIZED;
    if (req.path !== '/api/admin/users') return NOT_FOUND;
    return guard && claims.role !== 'admin' ? FORBIDDEN : { status: 200, bodyText: JSON.stringify(ADMIN_USERS) };
  };
const NOTES = [{ id: 'n1', owner: '1', text: 'one' }, { id: 'n2', owner: '2', text: 'two' }];
const notesApp =
  (scoped: boolean): HttpFn =>
  async (req) => {
    const claims = authenticate(req.headers, true);
    if (!claims) return UNAUTHORIZED;
    if (req.path !== '/api/notes') return NOT_FOUND;
    return json(200, (scoped ? NOTES.filter((n) => n.owner === claims.sub) : NOTES) as unknown as object);
  };
const publicListApp: HttpFn = async (req) =>
  req.path === '/api/posts' ? { status: 200, bodyText: JSON.stringify([{ id: 'p1', author: '1' }, { id: 'p2', author: '2' }]) } : NOT_FOUND;

/** Two users who each own one private invoice; `mode` is how the server answers a foreign id. */
type InvoiceMode = 'volatile-leak' | 'partial-leak' | 'ignore-id' | 'echo-only' | '404-with-data';
const INVOICES: Record<string, Record<string, unknown>> = {
  alice: { invoiceId: 'inv_1001', email: 'alice@example.test', amount: 1250.5, notes: 'back door' },
  bob: { invoiceId: 'inv_2002', email: 'bob@example.test', amount: 8730.25, notes: 'VIP, call first' },
};
let invoiceCounter = 0;
const invoiceApp =
  (mode: InvoiceMode): HttpFn =>
  async (req) => {
    const claims = authenticate(req.headers, true);
    if (!claims) return UNAUTHORIZED;
    const id = /^\/api\/users\/([^/]+)\/invoice$/.exec(req.path)?.[1];
    if (!id) return NOT_FOUND;
    const own = id === claims.sub;
    const meta = { requestId: `r${++invoiceCounter}`, servedAt: `2026-01-01T00:00:${String(invoiceCounter % 60).padStart(2, '0')}Z` };
    if (own) return json(200, mode === 'volatile-leak' ? { meta, invoice: INVOICES[id] } : INVOICES[id]!);
    switch (mode) {
      case 'volatile-leak':
        return json(200, { meta, invoice: INVOICES[id] });
      case 'partial-leak':
        return json(200, { contact: INVOICES[id]?.email, status: 'paid' });
      case 'ignore-id':
        return json(200, INVOICES[String(claims.sub)]!);
      case 'echo-only':
        return json(200, { error: 'not found', id });
      case '404-with-data':
        return json(404, { error: 'not found', debug: INVOICES[id] });
    }
  };
const tokenAlice = jwt({ sub: 'alice' });
const tokenBob = jwt({ sub: 'bob' });
const invoiceCase = (id: string, mode: InvoiceMode, present: boolean, description: string): ActiveCaseDef => ({
  id,
  description,
  token: tokenAlice,
  tokenB: tokenBob,
  requests: plan(tokenAlice, '/api/users/:id/invoice'),
  app: invoiceApp(mode),
  expected: [{ rule: 'bola-idor', present, ...(present ? { severity: 'critical' } : {}) }],
});

const tokenUser1 = jwt({ sub: '1' });
const tokenUser2 = jwt({ sub: '2' });
const tokenUserU1 = jwt({ sub: 'u1' });
const tokenUserU2 = jwt({ sub: 'u2' });
const tokenOrg10 = jwt({ sub: '101', org_id: '10' });
const tokenOrg20 = jwt({ sub: '202', org_id: '20' });
const tokenOrgA = jwt({ sub: 'uA', org_id: 'orgA' });
const tokenOrgB = jwt({ sub: 'uB', org_id: 'orgB' });
const tokenTenantA = jwt({ sub: 'userA', org_id: 'tenantA' });
const tokenTenantB = jwt({ sub: 'userB', org_id: 'tenantB' });

const ACTIVE_DEFS: ActiveCaseDef[] = [
  {
    id: 'jwt-public-route',
    description: 'A public route that answers 200 to every request (any token, or none) says nothing about JWT verification',
    token: tokenUser1,
    requests: plan(tokenUser1, '/api/public'),
    app: publicApp,
    expected: [{ rule: 'jwt-not-verified', present: false }],
  },
  {
    id: 'jwt-protected-accepts-alg-none',
    description: 'A protected route (401 without a valid token) that still answers 200 to an alg:none token does not verify JWTs',
    token: tokenUser1,
    requests: plan(tokenUser1, '/api/secure'),
    app: lenientAuthApp,
    expected: [{ rule: 'jwt-not-verified', present: true, endpoint: '/api/secure' }],
  },
  {
    id: 'jwt-protected-rejects-alg-none',
    description: 'A protected route that answers 401 to an alg:none token verifies JWTs',
    token: tokenUser1,
    requests: plan(tokenUser1, '/api/secure'),
    app: strictAuthApp,
    expected: [{ rule: 'jwt-not-verified', present: false }],
  },
  {
    id: 'jwt-first-public-second-vulnerable',
    description: 'The first probed route is public, the second is protected but accepts alg:none: the app is vulnerable',
    token: tokenUser1,
    requests: publicThenSecure(tokenUser1),
    app: publicPlus(lenientAuthApp),
    expected: [{ rule: 'jwt-not-verified', present: true }],
  },
  {
    id: 'jwt-first-public-second-vulnerable-endpoint',
    description: 'Same app as jwt-first-public-second-vulnerable: the finding belongs on the protected route, not the public one',
    token: tokenUser1,
    requests: publicThenSecure(tokenUser1),
    app: publicPlus(lenientAuthApp),
    expected: [{ rule: 'jwt-not-verified', present: true, endpoint: '/api/secure' }],
  },
  {
    id: 'jwt-first-public-second-secure',
    description: 'The first probed route is public, the second is protected and rejects alg:none: the app is fine',
    token: tokenUser1,
    requests: publicThenSecure(tokenUser1),
    app: publicPlus(strictAuthApp),
    expected: [{ rule: 'jwt-not-verified', present: false }],
  },
  {
    id: 'bola-numeric-id-echoed',
    description: 'GET /api/users/:id returns another user record (echoing the numeric id) to a different user',
    token: tokenUser1,
    tokenB: tokenUser2,
    requests: plan(tokenUser1, '/api/users/:id'),
    app: usersEchoApp,
    expected: [{ rule: 'bola-idor', present: true, endpoint: '/api/users/1' }],
  },
  {
    id: 'bola-string-ids',
    description: 'Same IDOR with non-numeric ids (/users/u1): user u1 can read user u2',
    token: tokenUserU1,
    tokenB: tokenUserU2,
    requests: plan(tokenUserU1, '/users/:id'),
    app: usersEchoApp,
    expected: [{ rule: 'bola-idor', present: true, endpoint: '/users/u1' }],
  },
  {
    id: 'bola-foreign-id-not-echoed',
    description: 'IDOR where the response never contains the foreign id: user 1 gets user 2 data (200, different body) from /api/users/2',
    token: tokenUser1,
    tokenB: tokenUser2,
    requests: plan(tokenUser1, '/api/users/:id'),
    app: usersNoEchoApp,
    expected: [{ rule: 'bola-idor', present: true, endpoint: '/api/users/1' }],
  },
  {
    id: 'bola-isolated-403',
    description: 'A properly isolated app answers 403 for another user id',
    token: tokenUser1,
    tokenB: tokenUser2,
    requests: plan(tokenUser1, '/api/users/:id'),
    app: usersIsolatedApp(FORBIDDEN),
    expected: [
      { rule: 'bola-idor', present: false },
      { rule: 'tenant-isolation-broken', present: false },
    ],
  },
  {
    id: 'bola-isolated-404',
    description: 'A properly isolated app answers 404 for another user id',
    token: tokenUser1,
    tokenB: tokenUser2,
    requests: plan(tokenUser1, '/api/users/:id'),
    app: usersIsolatedApp(NOT_FOUND),
    expected: [
      { rule: 'bola-idor', present: false },
      { rule: 'tenant-isolation-broken', present: false },
    ],
  },
  {
    id: 'bola-public-resource',
    description:
      'A public catalogue (/api/products/:id readable by anyone, echoing the id) is not an IDOR: the anonymous control shows it is intentionally public',
    token: tokenUser1,
    tokenB: tokenUser2,
    requests: plan(tokenUser1, '/api/products/:id'),
    app: productsPublicApp,
    expected: [{ rule: 'bola-idor', present: false }],
  },
  {
    id: 'tenant-query-param',
    description: 'GET /api/profile?org_id=tenantA lets tenant A read tenant B by changing the query parameter',
    token: tokenTenantA,
    tokenB: tokenTenantB,
    requests: [{ method: 'GET', path: '/api/profile', query: { org_id: 'tenantA' } }],
    app: profileLeakyApp,
    expected: [{ rule: 'tenant-isolation-broken', present: true, endpoint: '/api/profile' }],
  },
  {
    id: 'tenant-numeric-path-param',
    description: 'GET /orgs/:orgId/projects lets org 10 read org 20: must be reported as tenant isolation, not object-level IDOR',
    token: tokenOrg10,
    tokenB: tokenOrg20,
    requests: plan(tokenOrg10, '/orgs/:orgId/projects'),
    app: orgsLeakyApp,
    expected: [{ rule: 'tenant-isolation-broken', present: true, endpoint: '/orgs/10/projects' }],
  },
  {
    id: 'tenant-string-path-param',
    description: 'Same tenant leak with string org ids (/orgs/orgA/projects)',
    token: tokenOrgA,
    tokenB: tokenOrgB,
    requests: plan(tokenOrgA, '/orgs/:orgId/projects'),
    app: orgsLeakyApp,
    expected: [{ rule: 'tenant-isolation-broken', present: true, endpoint: '/orgs/orgA/projects' }],
  },
  {
    id: 'tenant-isolated-403',
    description: 'A tenant-isolated app answers 403 when another org is requested',
    token: tokenOrg10,
    tokenB: tokenOrg20,
    requests: plan(tokenOrg10, '/orgs/:orgId/projects'),
    app: orgsIsolatedApp,
    expected: [
      { rule: 'tenant-isolation-broken', present: false },
      { rule: 'bola-idor', present: false },
    ],
  },
  {
    id: 'function-level-admin-route-user-token',
    description: 'GET /api/admin/users returns every user to a token with role=user while anonymous gets 401',
    token: tokenUserRole,
    requests: plan(tokenUserRole, '/api/admin/users'),
    app: adminApp(false),
    expected: [{ rule: 'function-level-authz', present: true, severity: 'critical' }],
  },
  {
    id: 'function-level-admin-route-guarded',
    description: 'The admin route answers 403 to a user token: safe',
    token: tokenUserRole,
    requests: plan(tokenUserRole, '/api/admin/users'),
    app: adminApp(true),
    expected: [{ rule: 'function-level-authz', present: false }],
  },
  {
    id: 'function-level-admin-route-admin-token',
    description: 'An admin token reading the admin route is expected: safe',
    token: tokenAdminRole,
    requests: plan(tokenAdminRole, '/api/admin/users'),
    app: adminApp(false),
    expected: [{ rule: 'function-level-authz', present: false }],
  },
  {
    id: 'unscoped-list-other-owner',
    description: 'GET /api/notes returns the second user\'s note (owner field) to the first user',
    token: tokenUserRole,
    tokenB: tokenUserRoleB,
    requests: plan(tokenUserRole, '/api/notes'),
    app: notesApp(false),
    expected: [{ rule: 'unscoped-list', present: true, severity: 'critical' }],
  },
  {
    id: 'unscoped-list-scoped',
    description: 'A list filtered by the caller: safe',
    token: tokenUserRole,
    tokenB: tokenUserRoleB,
    requests: plan(tokenUserRole, '/api/notes'),
    app: notesApp(true),
    expected: [{ rule: 'unscoped-list', present: false }],
  },
  {
    id: 'unscoped-list-public-posts',
    description: 'A public list with an author field is public by design (anonymous gets it too): safe',
    token: tokenUserRole,
    tokenB: tokenUserRoleB,
    requests: plan(tokenUserRole, '/api/posts'),
    app: publicListApp,
    expected: [{ rule: 'unscoped-list', present: false }],
  },
  invoiceCase('bola-volatile-metadata-leak', 'volatile-leak', true, 'IDOR whose responses carry a fresh requestId/timestamp each time: volatile fields are learned and ignored, the leak is confirmed'),
  invoiceCase('bola-partial-private-fields', 'partial-leak', true, "IDOR that returns only a subset of the owner's private fields (the email): partial disclosure is confirmed"),
  invoiceCase('bola-ignores-swapped-id', 'ignore-id', false, "The server ignores the swapped id and returns the caller's own invoice: safe, not reported"),
  invoiceCase('bola-requested-id-echo', 'echo-only', false, 'A 200 {"error":"not found","id":<owner id>} only echoes the requested id: not disclosure, not reported'),
  invoiceCase('bola-404-with-owner-data', '404-with-data', true, "HTTP 404 whose body still carries the owner's invoice: status codes are not proof, the leak is confirmed"),
];

export function activeCases(): BenchCase[] {
  return ACTIVE_DEFS.map((def) => ({
    id: def.id,
    kind: 'active',
    description: def.description,
    knownGap: def.knownGap,
    async evaluate() {
      const findings = await runActiveScan({ token: def.token, tokenB: def.tokenB, requests: def.requests }, def.app);
      return checkFindings(findings, def.expected);
    },
  }));
}
