import { unauthenticatedRoutes } from '../src/analysis/routeAuth';
import { exportedMethods } from '../src/parser/nextRoutes';
import type { Route } from '../src/types';

const r = (method: string, path: string, file: string, line?: number): Route => ({ method, path, file, ...(line ? { line } : {}), guarded: false } as Route);
const sev = (routes: Route[], sources: Map<string, string>): string[] => unauthenticatedRoutes(routes, sources).map((x) => `${x.route.path}:${x.severity}`);
const AUTH_MODEL = ['lib/auth.ts', "import jwt from 'jsonwebtoken';\nexport const t = jwt.decode;\n"] as const;

describe('w3n route false positives', () => {
  it('client components calling a Request.Post helper are not routes', () => {
    const src = "'use client';\nimport React from 'react';\nexport function A(){\n  const go = async () => { await Request.Post('/api/run', async (res) => { setData(res); }); };\n  return <button onClick={go}/>;\n}\n";
    const out = sev([r('POST', '/api/run', 'src/components/agents/Agent.tsx', 4)], new Map([['src/components/agents/Agent.tsx', src], AUTH_MODEL]));
    expect(out).toEqual([]);
  });
  it('a tsx component without the directive is not a route file either', () => {
    const src = "import React from 'react';\nexport function A(){\n  useEffect(() => { Request.Post('/api/run', (res) => setData(res)); });\n  return null;\n}\n";
    expect(sev([r('POST', '/api/run', 'src/hooks/useRun.tsx', 3)], new Map([['src/hooks/useRun.tsx', src], AUTH_MODEL]))).toEqual([]);
  });
  it('still reports a real unguarded express route', () => {
    const src = "import express from 'express';\nconst app = express();\napp.post('/api/run', async (req, res) => { await db.run.create({ data: req.body }); res.json({}); });\n";
    expect(sev([r('POST', '/api/run', 'server/index.ts', 3)], new Map([['server/index.ts', src], AUTH_MODEL]))).toEqual(['/api/run:warning']);
  });
  it('recognises 410 stubs in Hono / c.json(..., 410) / reply.code shapes', () => {
    const src = [
      "import { Hono } from 'hono';", 'const app = new Hono();',
      "app.post('/a', (c) => c.json({ error: 'retired' }, 410));",
      "app.delete('/b', (c) => c.body(null, 410));",
      "app.post('/c', async (req, reply) => { return reply.code(501).send({}); });",
      "app.post('/d', (req, res) => { res.writeHead(410); res.end(); });",
      "app.post('/e', async (c) => { await db.thing.create({}); return c.json({}); });",
    ].join('\n');
    const routes = ['/a', '/b', '/c', '/d', '/e'].map((p, i) => r(p === '/b' ? 'DELETE' : 'POST', p, 'server/api.ts', 3 + i));
    expect(sev(routes, new Map([['server/api.ts', src], AUTH_MODEL]))).toEqual(['/e:warning']);
  });
  it('a Hono mount is guarded when the app calls a requireSession helper', () => {
    const mount = "import { handle } from 'hono/vercel';\nimport app from '@/server/api';\nconst handler = handle(app);\nexport { handler as GET, handler as POST };\n";
    const api = "import { Hono } from 'hono';\nconst app = new Hono();\nasync function requireSession(c) { if (!c.get('s')) throw new Error('x'); }\napp.post('/x', async (c) => { await requireSession(c); return c.json({}); });\nexport default app;\n";
    const out = sev([r('POST', '/api/[[...route]]', 'app/api/[[...route]]/route.ts')], new Map([['app/api/[[...route]]/route.ts', mount], ['server/api.ts', api], AUTH_MODEL]));
    expect(out).toEqual([]);
  });
  it('requireSession called as await requireSession(req) or destructured is a gate (info at most)', () => {
    const a = "import { requireSession } from '@/lib/session';\nexport async function POST(req) {\n  const { user } = await requireSession(req);\n  await db.t.create({ data: { u: user.id } });\n}\n";
    const out = sev([r('POST', '/api/a', 'app/api/a/route.ts')], new Map([['app/api/a/route.ts', a], AUTH_MODEL]));
    expect(out.every((s) => !s.endsWith(':warning') && !s.endsWith(':critical'))).toBe(true);
  });
  it('a route file holding only comments exports no methods', () => {
    const shapes = [
      '// export async function POST(req) {}\n',
      '/* export async function POST(req) {}\n// */\n',
      '// /*\n// export async function GET() {}\n// */\n',
      '/**\n * export const POST = async () => {};\n */\n',
      "const s = '// not a comment';\n// export { handler as POST };\n",
    ];
    for (const src of shapes) expect(exportedMethods(src)).toEqual([]);
    expect(exportedMethods('export async function POST() {}\n')).toEqual(['POST']);
    const only = '// export async function POST() {}\n';
    expect(sev([r('POST', '/api/ai', 'app/api/ai/route.ts')], new Map([['app/api/ai/route.ts', only], AUTH_MODEL]))).toEqual([]);
  });
});
