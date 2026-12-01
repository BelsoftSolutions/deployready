import { scanFiles, byRule } from './w2-helpers';

const PKG = { 'package.json': '{"dependencies":{"express":"4.18.0","jsonwebtoken":"9.0.0"}}' };
const NEXT = { 'package.json': '{"dependencies":{"next":"14.0.0","jsonwebtoken":"9.0.0"}}' };
const AUTHLIB = { 'lib/token.js': "const jwt = require('jsonwebtoken');\nexports.sign = (u) => jwt.sign({ u }, process.env.JWT_SECRET);\n" };
const sev = (f: Awaited<ReturnType<typeof scanFiles>>) => byRule(f, 'missing-auth-route').map((x) => x.severity);

const ROUTER = "const express = require('express');\nconst router = express.Router();\nrouter.delete('/:id', async (req, res) => {\n  await db.item.deleteOne({ id: req.params.id });\n  res.json({ ok: true });\n});\nmodule.exports = router;\n";

describe('w1h: missing-auth-route guard recognition', () => {
  it('still critical: DELETE with no guard anywhere', async () => {
    const f = await scanFiles({
      ...PKG,
      ...AUTHLIB,
      'routes/items.js': ROUTER,
      'app.js': "const express = require('express');\nconst items = require('./routes/items');\nconst app = express();\napp.use('/api/items', items);\n",
    });
    expect(sev(f)).toEqual(['critical']);
  });

  it('no finding: router mounted behind a guard alias that wraps a router factory in an object map', async () => {
    const f = await scanFiles({
      ...PKG,
      ...AUTHLIB,
      'modules/items.routes.ts':
        "import { Router } from 'express';\nexport function itemsRouter(svc: any) {\n  const router = Router();\n  router.delete('/:id', async (req, res) => {\n    await svc.remove(req.params.id);\n    res.json({ ok: true });\n  });\n  return router;\n}\n",
      'routes.ts':
        "import { Router } from 'express';\nimport { requireSignedIn } from './auth';\nimport { itemsRouter } from './modules/items.routes';\nexport function build(deps: any) {\n  const router = Router();\n  const authenticated = requireSignedIn(deps.auth);\n  router.use('/workspaces', authenticated, wrap({\n    content: {\n      '/items': itemsRouter(deps.svc),\n    },\n  }));\n  return router;\n}\n",
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });

  it('no finding: entry file applies the auth middleware before mounting the router file', async () => {
    const f = await scanFiles({
      ...PKG,
      ...AUTHLIB,
      'routes/items.js': ROUTER,
      'server.js': "const express = require('express');\nconst { authMiddleware } = require('./mw');\nconst items = require('./routes/items');\nconst app = express();\napp.use(authMiddleware);\napp.use('/api/items', items);\n",
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });

  it('critical: auth middleware is applied only AFTER the router is mounted', async () => {
    const f = await scanFiles({
      ...PKG,
      ...AUTHLIB,
      'routes/items.js': ROUTER,
      'server.js': "const express = require('express');\nconst { authMiddleware } = require('./mw');\nconst items = require('./routes/items');\nconst app = express();\napp.use('/api/items', items);\napp.use(authMiddleware);\n",
    });
    expect(sev(f)).toEqual(['critical']);
  });

  it('critical: a different router is the guarded one', async () => {
    const f = await scanFiles({
      ...PKG,
      ...AUTHLIB,
      'routes/items.js': ROUTER,
      'routes/other.js': "const express = require('express');\nconst r = express.Router();\nr.get('/', (req, res) => res.json([]));\nmodule.exports = r;\n",
      'server.js': "const express = require('express');\nconst items = require('./routes/items');\nconst other = require('./routes/other');\nconst app = express();\napp.use('/api/other', requireAuth, other);\napp.use('/api/items', items);\n",
    });
    expect(sev(f)).toEqual(['critical']);
  });

  it('no finding: mounting file is itself mounted behind auth (one level up)', async () => {
    const f = await scanFiles({
      ...PKG,
      ...AUTHLIB,
      'routes/items.js': ROUTER,
      'routes/index.js': "const express = require('express');\nconst r = express.Router();\nr.use('/items', require('./items'));\nmodule.exports = r;\n",
      'server.js': "const express = require('express');\nconst api = require('./routes');\nconst app = express();\napp.use('/api', verifyJwt, api);\n",
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });

  it('no finding: Next.js handler calls a helper that throws when nobody is signed in', async () => {
    const f = await scanFiles({
      ...NEXT,
      'lib/session.ts':
        "export async function getSignedInCustomer() {\n  const session = await readSession();\n  if (!session) throw new Error('Unauthorized');\n  return session.customer;\n}\n",
      'app/api/cart/route.ts':
        "import { getSignedInCustomer } from '@/lib/session';\nexport async function DELETE(req: Request) {\n  const c = await getSignedInCustomer();\n  await prisma.cart.deleteMany({ where: { customerId: c.id } });\n  return Response.json({ ok: true });\n}\n",
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });

  it('critical: a helper with a guard-looking name that never rejects anyone', async () => {
    const f = await scanFiles({
      ...NEXT,
      ...AUTHLIB,
      'lib/session.ts': "export async function getCurrentCustomer() {\n  return db.customer.findFirst();\n}\n",
      'app/api/cart/route.ts':
        "import { getCurrentCustomer } from '@/lib/session';\nexport async function DELETE(req: Request) {\n  const c = await getCurrentCustomer();\n  await prisma.cart.deleteMany({ where: { customerId: c.id } });\n  return Response.json({ ok: true });\n}\n",
    });
    expect(sev(f).every((s) => s !== 'info')).toBe(true);
    expect(byRule(f, 'missing-auth-route').length).toBeGreaterThan(0);
  });

  it('info: unresolved guard-looking helper (defined in an installed package)', async () => {
    const f = await scanFiles({
      ...NEXT,
      ...AUTHLIB,
      'app/api/cart/route.ts':
        "import { checkWorkspaceAccess } from '@acme/access';\nexport async function DELETE(req: Request) {\n  await checkWorkspaceAccess(req);\n  await prisma.cart.deleteMany({});\n  return Response.json({ ok: true });\n}\n",
    });
    expect(sev(f)).toEqual(['info']);
  });

  it('no finding: early `if (!session) return` after reading the session', async () => {
    const f = await scanFiles({
      ...NEXT,
      ...AUTHLIB,
      'app/api/notes/[id]/route.ts':
        "export async function DELETE(req: Request, { params }: any) {\n  const session = await getSession(req);\n  if (!session) {\n    return new Response('no', { status: 401 });\n  }\n  await prisma.note.delete({ where: { id: params.id } });\n  return Response.json({ ok: true });\n}\n",
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });

  it('critical: `if (!note) return` is not an identity check', async () => {
    const f = await scanFiles({
      ...NEXT,
      ...AUTHLIB,
      'app/api/notes/[id]/route.ts':
        "export async function DELETE(req: Request, { params }: any) {\n  const note = await prisma.note.findUnique({ where: { id: params.id } });\n  if (!note) return new Response('nope', { status: 404 });\n  await prisma.note.delete({ where: { id: params.id } });\n  return Response.json({ ok: true });\n}\n",
    });
    expect(sev(f)).toEqual(['critical']);
  });

  it('python: Flask before_request hook that aborts 401 guards the file', async () => {
    const f = await scanFiles({
      'requirements.txt': 'flask\nflask-login\n',
      'app.py':
        "from flask import Flask, abort, session\napp = Flask(__name__)\n@app.before_request\ndef check():\n    if 'uid' not in session:\n        abort(401)\n@app.route('/items/<int:i>', methods=['DELETE'])\ndef rm(i):\n    db.session.execute('DELETE FROM items WHERE id=1')\n    return 'ok'\n",
    });
    expect(byRule(f, 'missing-auth-route')).toHaveLength(0);
  });
});

describe('w1h: open-redirect from an own base URL', () => {
  const REDIR = (base: string) =>
    `import { NextResponse } from 'next/server';\nexport async function GET(req: Request) {\n  const searchParams = (req as any).nextUrl.searchParams;\n  const error = searchParams.get('error');\n  const baseUrl = ${base};\n  return NextResponse.redirect(\`\${baseUrl}/dashboard?status=error&error=\${error}\`);\n}\n`;
  it('no finding: env base or Host header, user input only in the query string', async () => {
    const f = await scanFiles({ ...NEXT, 'app/api/cb/route.ts': REDIR("process.env.APP_URL || `https://${req.headers.get('host')}`") });
    expect(byRule(f, 'open-redirect')).toHaveLength(0);
  });
  it('still reports: the base itself comes from the query', async () => {
    const f = await scanFiles({ ...NEXT, 'app/api/cb/route.ts': REDIR("searchParams.get('base') || 'https://x.example'") });
    expect(byRule(f, 'open-redirect').length).toBeGreaterThan(0);
  });
});
