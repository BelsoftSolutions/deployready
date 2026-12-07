/**
 * A loopback app that speaks tRPC's HTTP wire format with the superjson
 * transformer (the aural-oss shape the 0.8.1 pilot needed a hand-written
 * policy for):
 *
 *   GET  /api/trpc/session.list                                    the caller's sessions
 *   GET  /api/trpc/session.getById?input={"json":{"id":"s_bob"}}   one session
 *   POST /api/trpc/session.rename   {"json":{"id":"s_bob","title":"..."}}
 *
 * Answers are { result: { data: { json: ... } } }. `vulnerable: true` drops the
 * owner check on getById and rename.
 */
import * as http from 'http';
import type { AddressInfo } from 'net';

export const TRPC_TOKENS: Record<string, string> = { alice: 'tok-alice-t001', bob: 'tok-bob-t002' };

interface Row {
  id: string;
  owner: string;
  title: string;
}

export interface TrpcApp {
  baseUrl: string;
  requests: { method: string; path: string; search: string; body?: unknown }[];
  sessions: Map<string, Row>;
  close: () => Promise<void>;
}

export async function startTrpcApp(opts: { vulnerable: boolean }): Promise<TrpcApp> {
  const sessions = new Map<string, Row>([
    ['s_alice', { id: 's_alice', owner: 'alice', title: 'alice interview with candidate 7' }],
    ['s_bob', { id: 's_bob', owner: 'bob', title: 'bob confidential interview notes' }],
  ]);
  const requests: TrpcApp['requests'] = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x');
      let body: { json?: Record<string, unknown> } = {};
      try {
        body = raw ? (JSON.parse(raw) as typeof body) : {};
      } catch {
        /* ignore */
      }
      requests.push({ method: req.method ?? 'GET', path: url.pathname, search: url.search, ...(raw ? { body } : {}) });
      const ok = (data: unknown) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ result: { data: { json: data } } }));
      };
      const err = (status: number, code: string) => {
        res.writeHead(status, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: { json: { message: code, code: -32001, data: { code, httpStatus: status } } } }));
      };
      const tok = (req.headers.authorization ?? '').replace(/^Bearer\s+/i, '');
      const user = Object.entries(TRPC_TOKENS).find(([, t]) => t === tok)?.[0] ?? null;
      if (!user) return err(401, 'UNAUTHORIZED');
      const view = ({ owner: _o, ...rest }: Row) => rest;
      const proc = url.pathname.replace(/^\/api\/trpc\//, '');
      if (proc === 'session.list' && req.method === 'GET') return ok([...sessions.values()].filter((r) => r.owner === user).map(view));
      if (proc === 'session.getById' && req.method === 'GET') {
        let input: { json?: { id?: string } } = {};
        try {
          input = JSON.parse(url.searchParams.get('input') ?? '{}') as typeof input;
        } catch {
          return err(400, 'BAD_REQUEST');
        }
        const row = sessions.get(String(input.json?.id));
        if (!row || (!opts.vulnerable && row.owner !== user)) return err(404, 'NOT_FOUND');
        return ok(view(row));
      }
      if (proc === 'session.rename' && req.method === 'POST') {
        const row = sessions.get(String(body.json?.id));
        if (!row || (!opts.vulnerable && row.owner !== user)) return err(404, 'NOT_FOUND');
        row.title = String(body.json?.title ?? row.title);
        return ok({ id: row.id });
      }
      return err(404, 'NOT_FOUND');
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const port = (server.address() as AddressInfo).port;
  return { baseUrl: `http://127.0.0.1:${port}`, requests, sessions, close: () => new Promise<void>((r) => server.close(() => r())) };
}

/** Project files for the same app, for route discovery. */
export const TRPC_PROJECT: Record<string, string> = {
  'package.json': JSON.stringify({ name: 'trpc-fixture', dependencies: { next: '14.2.0', '@trpc/server': '10.45.0', superjson: '2.2.1', zod: '3.23.0' } }),
  'src/server/trpc.ts': `import { initTRPC, TRPCError } from "@trpc/server";
import superjson from "superjson";
const t = initTRPC.context<{ userId?: string }>().create({ transformer: superjson });
export const router = t.router;
export const publicProcedure = t.procedure;
export const protectedProcedure = t.procedure.use(({ ctx, next }) => {
  if (!ctx.userId) throw new TRPCError({ code: "UNAUTHORIZED" });
  return next({ ctx });
});
`,
  'src/server/routers/session.ts': `import { z } from "zod";
import { router, protectedProcedure } from "../trpc";
export const sessionRouter = router({
  list: protectedProcedure.query(({ ctx }) => []),
  getById: protectedProcedure.input(z.object({ id: z.string() })).query(({ input }) => null),
  rename: protectedProcedure.input(z.object({ id: z.string(), title: z.string() })).mutation(({ input }) => null),
  remove: protectedProcedure.input(z.object({ id: z.string() })).mutation(({ input }) => null),
  create: protectedProcedure.input(z.object({ interviewId: z.string() })).mutation(({ input }) => null),
});
`,
  'src/server/routers/auth.ts': `import { z } from "zod";
import { router, publicProcedure } from "../trpc";
export const authRouter = router({
  login: publicProcedure.input(z.object({ email: z.string() })).mutation(() => null),
});
`,
  'src/server/routers/_app.ts': `import { router } from "../trpc";
import { sessionRouter } from "./session";
import { authRouter } from "./auth";
export const appRouter = router({
  auth: authRouter,
  session: sessionRouter,
  admin: router({ stats: publicProcedure.query(() => 1) }),
});
export type AppRouter = typeof appRouter;
`,
  'src/app/api/trpc/[trpc]/route.ts': `import { fetchRequestHandler } from "@trpc/server/adapters/fetch";
import { appRouter } from "@/server/routers/_app";
const handler = (req: Request) => fetchRequestHandler({ endpoint: "/api/trpc", req, router: appRouter, createContext: () => ({}) });
export { handler as GET, handler as POST };
`,
  'src/app/api/rate-limits/route.ts': `export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);
  const userId = searchParams.get("userId");
  const verbose = searchParams.get("verbose");
  return Response.json({ userId, verbose });
}
`,
};
