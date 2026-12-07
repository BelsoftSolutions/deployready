/**
 * tRPC procedure discovery (0.8.2).
 *
 * A tRPC app exposes one catch-all HTTP route (`/api/trpc/[trpc]`), so route
 * discovery used to see a single opaque endpoint and the authorization policy
 * had to be written by hand. This reads the router definitions statically:
 *
 *   export const sessionRouter = router({ getById: protectedProcedure.input(z.object({ id: z.string() })).query(...) })
 *   export const appRouter = router({ session: sessionRouter })
 *
 * and emits one route per procedure: a query is `GET <endpoint>/session.getById`,
 * a mutation `POST <endpoint>/session.delete` (tRPC's HTTP mapping), with the
 * top-level `z.object` input keys and whether superjson is the transformer, so
 * `policy init` can draft `?input={"json":{"id":":id"}}` bindings. Static only:
 * routers built dynamically, merged with `mergeRouters` or imported from a
 * package are not followed (noted, never guessed).
 */
import * as path from 'path';
import { parse } from '@babel/parser';
import type { Node, ObjectExpression, Expression } from '@babel/types';
import type { Route } from '../types';
import { FileWalker, type WalkedFile } from '../utils/FileWalker';

const JS_TS = /\.(?:[cm]?[jt]sx?)$/i;
const MAX_FILE = 512 * 1024;
const ROUTER_FACTORY = /^(?:router|createTRPCRouter|createRouter|createTrpcRouter|t\.router|trpc\.router)$/;

interface Procedure {
  name: string;
  kind: 'query' | 'mutation' | 'subscription';
  base: string;
  input: string[];
  line: number;
}

interface RouterDef {
  file: string;
  procedures: Procedure[];
  /** key -> referenced router variable name */
  children: Map<string, string>;
  /** inline nested routers */
  nested: Map<string, RouterDef>;
}

export interface TrpcDiscovery {
  routes: Route[];
  notes: string[];
}

function calleeName(n: Node): string | null {
  if (n.type === 'Identifier') return n.name;
  if (n.type === 'MemberExpression' && n.object.type === 'Identifier' && n.property.type === 'Identifier') return `${n.object.name}.${n.property.name}`;
  return null;
}

function keyName(n: Node): string | null {
  if (n.type === 'Identifier') return n.name;
  if (n.type === 'StringLiteral') return n.value;
  return null;
}

function unwrap(e: Node): Node {
  let n = e;
  while (n.type === 'TSAsExpression' || n.type === 'TSSatisfiesExpression' || n.type === 'TSNonNullExpression' || n.type === 'ParenthesizedExpression') n = n.expression;
  return n;
}

/** Keys of `z.object({...})` (also `.strict()`, `.optional()` wrappers) in an `.input(...)` argument. */
function inputKeys(arg: Node | undefined): string[] {
  if (!arg) return [];
  let n: Node = unwrap(arg);
  // z.object({...}).strict() / .partial() ... -> walk down to the z.object call
  for (let i = 0; i < 6 && n.type === 'CallExpression'; i++) {
    const c = n.callee;
    if (c.type === 'MemberExpression' && c.property.type === 'Identifier' && c.property.name === 'object' && n.arguments[0]?.type === 'ObjectExpression') {
      return (n.arguments[0] as ObjectExpression).properties.flatMap((p) => (p.type === 'ObjectProperty' ? (keyName(p.key) ?? []) : []));
    }
    if (c.type === 'MemberExpression') n = c.object;
    else break;
  }
  return [];
}

/** A procedure chain: base.use(...).input(...).query(...). */
function procedureOf(name: string, value: Node): Procedure | null {
  const n = unwrap(value);
  if (n.type !== 'CallExpression' || n.callee.type !== 'MemberExpression' || n.callee.property.type !== 'Identifier') return null;
  const kind = n.callee.property.name;
  if (kind !== 'query' && kind !== 'mutation' && kind !== 'subscription') return null;
  let input: string[] = [];
  let cur: Node = n.callee.object;
  for (let i = 0; i < 20; i++) {
    cur = unwrap(cur);
    if (cur.type === 'CallExpression' && cur.callee.type === 'MemberExpression') {
      if (cur.callee.property.type === 'Identifier' && cur.callee.property.name === 'input' && input.length === 0) input = inputKeys(cur.arguments[0] as Node | undefined);
      cur = cur.callee.object;
      continue;
    }
    break;
  }
  const base = calleeName(cur) ?? 'procedure';
  return { name, kind, base, input, line: n.loc?.start.line ?? 1 };
}

function routerOf(obj: ObjectExpression, file: string): RouterDef {
  const def: RouterDef = { file, procedures: [], children: new Map(), nested: new Map() };
  for (const p of obj.properties) {
    if (p.type !== 'ObjectProperty') continue;
    const key = keyName(p.key);
    if (!key) continue;
    const v = unwrap(p.value as Node);
    if (v.type === 'Identifier') {
      def.children.set(key, v.name);
      continue;
    }
    if (v.type === 'CallExpression' && ROUTER_FACTORY.test(calleeName(v.callee) ?? '') && v.arguments[0]?.type === 'ObjectExpression') {
      def.nested.set(key, routerOf(v.arguments[0] as ObjectExpression, file));
      continue;
    }
    const proc = procedureOf(key, v);
    if (proc) def.procedures.push(proc);
  }
  return def;
}

/** Endpoint from a tRPC handler file path: app/api/trpc/[trpc]/route.ts -> /api/trpc. */
function endpointFromFile(rel: string): string | null {
  const m = /(?:^|\/)(?:src\/)?(?:app|pages)(\/.*?)\/\[(?:\.\.\.)?[^\]]+\](?:\/route)?\.[cm]?[jt]sx?$/.exec(rel);
  if (!m) return null;
  return m[1]!.split('/').filter((s) => s && !/^\(.*\)$/.test(s)).reduce((acc, s) => `${acc}/${s}`, '') || null;
}

/** Discover tRPC procedures. Cheap when the project does not use tRPC (one substring check per file). */
export async function discoverTrpcRoutes(files: WalkedFile[]): Promise<TrpcDiscovery> {
  const notes: string[] = [];
  const sources: { rel: string; text: string }[] = [];
  for (const f of files) {
    if (!JS_TS.test(f.relPath) || f.size > MAX_FILE || /(?:^|\/)node_modules\//.test(f.relPath)) continue;
    let text: string;
    try {
      text = await FileWalker.read(f);
    } catch {
      continue;
    }
    if (text.includes('@trpc/') || /\b(?:createTRPCRouter|publicProcedure|protectedProcedure)\b|\b(?:router|createRouter|createTrpcRouter)\s*\(\s*\{/.test(text)) sources.push({ rel: f.relPath, text });
  }
  // Only a project that imports tRPC itself (a root router file need not import @trpc/server directly).
  if (!sources.some((s) => s.text.includes('@trpc/server'))) return { routes: [], notes };

  const routers = new Map<string, RouterDef>();
  const childNames = new Set<string>();
  const handlerRoots = new Set<string>();
  const endpoints = new Set<string>();
  let superjson = false;

  for (const { rel, text } of sources) {
    if (/transformer\s*:\s*superjson\b/.test(text)) superjson = true;
    const ep = /\bendpoint\s*:\s*['"`](\/[^'"`]*)['"`]/.exec(text);
    if (ep && /(?:fetchRequestHandler|createNextApiHandler|createHTTPHandler|createExpressMiddleware)/.test(text)) endpoints.add(ep[1]!.replace(/\/+$/, ''));
    if (/(?:createNextApiHandler|fetchRequestHandler)/.test(text)) {
      const fromFile = endpointFromFile(rel);
      if (fromFile && !ep) endpoints.add(fromFile);
    }
    const mount = /\.use\(\s*['"`](\/[^'"`]*)['"`]\s*,\s*(?:\w+\.)?createExpressMiddleware/.exec(text);
    if (mount) endpoints.add(mount[1]!.replace(/\/+$/, ''));
    for (const m of text.matchAll(/\brouter\s*:\s*([A-Za-z_$][\w$]*)/g)) handlerRoots.add(m[1]!);

    if (!/\b(?:router|createTRPCRouter|createRouter|createTrpcRouter)\s*\(/.test(text)) continue;
    let ast;
    try {
      ast = parse(text, { sourceType: 'unambiguous', errorRecovery: true, plugins: ['typescript', 'jsx', 'decorators-legacy', 'topLevelAwait'] });
    } catch {
      notes.push(`tRPC: could not parse ${rel}; its procedures are not listed.`);
      continue;
    }
    const visit = (stmts: Node[]): void => {
      for (const s0 of stmts) {
        const s = s0.type === 'ExportNamedDeclaration' && s0.declaration ? s0.declaration : s0;
        if (s.type !== 'VariableDeclaration') continue;
        for (const d of s.declarations) {
          if (d.id.type !== 'Identifier' || !d.init) continue;
          const init = unwrap(d.init as Expression);
          if (init.type === 'CallExpression' && ROUTER_FACTORY.test(calleeName(init.callee) ?? '') && init.arguments[0]?.type === 'ObjectExpression') {
            const def = routerOf(init.arguments[0] as ObjectExpression, rel);
            routers.set(d.id.name, def);
            const collect = (r: RouterDef): void => {
              for (const c of r.children.values()) childNames.add(c);
              for (const n of r.nested.values()) collect(n);
            };
            collect(def);
          }
        }
      }
    };
    visit(ast.program.body as Node[]);
  }
  if (routers.size === 0) return { routes: [], notes };

  const endpoint = [...endpoints][0] ?? '/api/trpc';
  if (endpoints.size > 1) notes.push(`tRPC: several endpoints found (${[...endpoints].join(', ')}); procedures are listed under ${endpoint}.`);
  if (endpoints.size === 0) notes.push('tRPC: no handler endpoint found; procedures are listed under /api/trpc (the common default).');

  const roots = [...routers.keys()].filter((n) => handlerRoots.has(n));
  const top = roots.length ? roots : [...routers.keys()].filter((n) => !childNames.has(n));
  const routes: Route[] = [];
  const seen = new Set<string>();
  const unresolved = new Set<string>();
  const walk = (def: RouterDef, prefix: string[], depth: number): void => {
    if (depth > 8) return;
    for (const p of def.procedures) {
      if (p.kind === 'subscription') continue;
      const procedure = [...prefix, p.name].join('.');
      const method = p.kind === 'query' ? 'GET' : 'POST';
      const key = `${method} ${procedure}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const guarded = !/^public/i.test(p.base) && /protected|authed|authenticated|private|admin|user|member|org|owner/i.test(p.base);
      routes.push({
        method,
        path: `${endpoint}/${procedure}`,
        file: def.file,
        line: p.line,
        guarded,
        source: 'trpc',
        trpc: { procedure, kind: p.kind, base: p.base, ...(p.input.length ? { input: p.input } : {}), ...(superjson ? { superjson: true } : {}) },
      });
    }
    for (const [k, name] of def.children) {
      const child = routers.get(name);
      if (child) walk(child, [...prefix, k], depth + 1);
      else unresolved.add(name);
    }
    for (const [k, n] of def.nested) walk(n, [...prefix, k], depth + 1);
  };
  for (const name of top) walk(routers.get(name)!, [], 0);
  if (unresolved.size) notes.push(`tRPC: router(s) ${[...unresolved].slice(0, 8).join(', ')} are referenced but not defined with router({...}) in the project; their procedures are not listed.`);
  if (routes.length) notes.push(`tRPC: ${routes.length} procedure(s) found under ${endpoint} (${path.posix.basename(endpoint) || 'trpc'}).`);
  return { routes, notes };
}
