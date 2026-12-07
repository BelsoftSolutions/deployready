# Route discovery (on by default, nothing guessed)

The live tests request a path only when there is evidence for it: the code defines it, a spec on disk declares it, or the running app itself advertises it. Anything else is never requested unless you opt in to the [common-path probe](COMMON-PATH-PROBE.md).

## OpenAPI/Swagger from disk

DeployReady reads `openapi.{json,yaml,yml}` and `swagger.{json,yaml,yml}` from your project (at most 5 files of 2 MB each, respecting `.gitignore`; no request is involved) and treats every `method + path` in them as a route, so it works for stacks that have no code parser. A Swagger 2 `basePath`, or an OpenAPI 3 `servers[0].url` that is a relative path or a loopback URL, is used as the prefix; a production hostname's path is not trusted. A spec operation counts as guarded when it has a non-empty `security` (or the spec has a global one). Block-style YAML is supported; flow-style YAML it cannot read is skipped with an info line. Paths with parameters and non-GET operations are listed as "could not check", never requested.

## Advertised links

From responses the scan already fetched from discovered or spec-declared routes, DeployReady follows what the app itself advertises: same-origin `<a href>` and `<link href>`, `Link:` headers with `rel` `sitemap`, `service-desc` or `describedby`, and OpenAPI documents served by an advertised path. `robots.txt` and `sitemap.xml` are read only if your project has such a file in a static folder (`public/`, `static/`, `www/`, `dist/`, project root) or a response or route points at them; they are never requested on a hunch. Limits: one level deep, at most 25 new GET paths per scan, no static assets, no other hosts, no `mailto:`/`javascript:`/`#`, and no link whose path contains logout, signout, delete, remove, destroy, unsubscribe, revoke, reset or cancel as a whole word. With no discovered route there is no page to read links from, so nothing is requested. Use `--verbose` to see why each path was requested (`advertised by GET /x (link)`).

## tRPC procedures

A tRPC app has one catch-all HTTP route (`/api/trpc/[trpc]`), which says nothing about what it serves. When the project imports `@trpc/server`, DeployReady reads the router definitions statically (`router({...})`, `t.router`, `createTRPCRouter`), follows child routers referenced by name (`session: sessionRouter`) and inline `router({...})` objects from the root router passed to the handler, and lists every procedure as its own route:

- a query as `GET <endpoint>/<router>.<procedure>`, a mutation as `POST <endpoint>/<router>.<procedure>` (tRPC's HTTP mapping); subscriptions are skipped;
- the endpoint comes from the handler (`fetchRequestHandler({ endpoint })`, `createNextApiHandler` in `pages/api/trpc/[trpc]`, `app.use('/trpc', createExpressMiddleware(...))`), else the common default `/api/trpc` with a note;
- the top-level keys of the `.input(z.object({...}))` schema and whether `superjson` is the transformer are kept for `policy init`;
- a procedure built on a base whose name looks guarded (`protectedProcedure`, `authedProcedure`, `adminProcedure`, ...) counts as guarded, `publicProcedure` does not. This is a name heuristic, so tRPC procedures are used for policy drafting and the active authorization test only: they do not produce static missing-auth findings and the anonymous route probe skips them.

Not followed (listed in the discovery notes, never guessed): routers built dynamically, merged with `mergeRouters` / `t.mergeRouters`, or imported from another package; input schemas that are not an inline `z.object`.

## Query parameters

For JavaScript, TypeScript and Python routes, DeployReady records the query parameters the handler itself reads: `searchParams.get('userId')`, `req.query.userId`, `req.query['userId']`, `const { userId } = req.query`, Hono `c.req.query('userId')`, Flask `request.args.get('userId')`. It looks only inside the handler's own part of the file (the exported `GET`/`POST` function of a Next.js route file, the lines up to the next route in a router file). `policy init` turns id-like parameters (`id`, `userId`, `chat_id`, ...) into query bindings such as `GET /api/rate-limits?userId=:userId`. FastAPI `Query(...)` parameters are not read yet.
