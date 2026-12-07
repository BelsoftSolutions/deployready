/**
 * `deployready policy init`: draft the authorization matrix from the routes AND the data model.
 *
 * The route-only draft (src/active/policy.ts `draftPolicy`) guesses from route names. This module
 * keeps that draft and sharpens it with the data model: which table each route touches in code,
 * and whether that table has an ownership column (user_id, owner_id, tenant_id, org_id, ...).
 * Every resource gets a `confidence` (high | medium | low) and one `evidence` line. The output
 * stays a DRAFT for a human to review; nothing is written over an existing policy without --force.
 */
import * as fs from 'fs/promises';
import * as path from 'path';
import type { Route } from '../../types';
import { initPolicy } from '../../active/policyInit';
import type { PolicyInitResult } from '../../active/policyInit';
import { PROJECT_CONFIG_FILE } from '../../active/projectConfig';
import { normalizePattern } from '../../active/policy';
import { readDataModel } from './dataModel';
import type { DataModel, ModelTable } from './dataModel';

export interface PolicyDraftOptions {
  force?: boolean;
  print?: boolean;
  now?: Date;
}

export interface PolicyDraftResult extends PolicyInitResult {
  /** Plain-English one-liner, e.g. "12 routes, 9 need login, 3 admin, 5 tables with an owner column". */
  summary: string;
}

type Confidence = 'high' | 'medium' | 'low';
type Level = 'none' | 'read' | 'own' | 'manage';

interface DraftResource {
  name: string;
  _why?: string;
  routes: (string | { route: string })[];
  access: Record<string, Level>;
  tenantScoped: boolean;
  [k: string]: unknown;
}

const esc = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const singular = (s: string): string => s.toLowerCase().replace(/ies$/, 'y').replace(/s$/, '');

/** Where in `text` the table is used by code (an ORM call, a Supabase `.from()`, raw SQL), or null. */
function findUse(text: string, table: ModelTable): { line: number } | null {
  const patterns: RegExp[] = [];
  for (const id of table.identifiers) {
    const e = esc(id);
    patterns.push(new RegExp(`\\.${e}\\.(?:find\\w*|create\\w*|update\\w*|delete\\w*|upsert|count|aggregate|groupBy)\\b`));
    patterns.push(new RegExp(`\\b(?:from|insert|update|delete|into|select)\\(\\s*${e}\\b`));
    if (/^[A-Z]/.test(id)) patterns.push(new RegExp(`^(?!\\s*(?:from|import)\\b).*\\b${e}\\b`, 'm'));
  }
  const n = esc(table.name);
  patterns.push(new RegExp(`\\.from\\(\\s*['"\`]${n}['"\`]`));
  patterns.push(new RegExp(`\\b(?:from|into|update|join)\\s+["\`]?(?:public\\.)?${n}\\b`, 'i'));
  let best = -1;
  for (const re of patterns) {
    const m = re.exec(text);
    if (m && (best < 0 || m.index < best)) best = m.index;
  }
  return best < 0 ? null : { line: text.slice(0, best).split('\n').length };
}

function kindOf(r: DraftResource): 'admin' | 'catalog' | 'owned' {
  if (r.access.user === 'none' && r.access.admin === 'manage') return 'admin';
  if (r.access.anonymous === 'read') return 'catalog';
  return 'owned';
}

// The query part (?userId=:userId, a tRPC ?input= template) is not part of the discovered route's key.
const routeText = (e: string | { route: string }): string => (typeof e === 'string' ? e : e.route).split('?')[0]!;

function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

/** Enrich a route-only draft policy in place. Pure given the file reader. */
export async function enrichPolicy(
  policy: Record<string, unknown>,
  routes: Route[],
  model: DataModel,
  readSource: (rel: string) => Promise<string | null>,
): Promise<{ summary: string }> {
  const byKey = new Map<string, Route>();
  for (const r of routes) {
    const key = `${r.method.toUpperCase()} ${normalizePattern(r.path)}`;
    if (!byKey.has(key)) byKey.set(key, r);
  }
  const resources = (policy.resources ?? []) as DraftResource[];
  const cache = new Map<string, string | null>();
  const source = async (rel: string): Promise<string | null> => {
    if (!cache.has(rel)) cache.set(rel, await readSource(rel));
    return cache.get(rel) ?? null;
  };

  let needLogin = 0;
  let admin = 0;
  for (const res of resources) {
    const kind = kindOf(res);
    const texts = res.routes.map(routeText);
    const matched = texts.map((t) => byKey.get(t)).filter((r): r is Route => Boolean(r));

    // Tables this resource touches: direct use in the route file (strong) or the resource name (weak).
    const used: { table: ModelTable; where: string }[] = [];
    for (const r of matched) {
      const text = await source(r.file);
      if (text === null) continue;
      for (const t of model.tables) {
        const hit = findUse(text, t);
        if (hit && !used.some((u) => u.table === t)) used.push({ table: t, where: `${r.file}:${hit.line}` });
      }
    }
    const strong = used.length > 0;
    const weak = strong ? [] : model.tables.filter((t) => singular(t.name) === singular(res.name));
    const candidates = strong ? used : weak.map((table) => ({ table, where: '' }));
    const owned = candidates.filter((c) => c.table.ownerColumns.length > 0);
    const userOwned = owned.find((c) => c.table.ownerColumns.some((o) => o.kind === 'user'));
    const tenantOwned = owned.find((c) => c.table.ownerColumns.some((o) => o.kind === 'tenant'));

    let confidence: Confidence = 'low';
    let evidence: string;
    if (kind === 'admin') {
      confidence = 'medium';
      evidence = `route ${texts[0] ?? res.name} has an admin/internal path segment`;
    } else if (userOwned) {
      const col = userOwned.table.ownerColumns.find((o) => o.kind === 'user')!.column;
      res.access = { anonymous: 'none', user: 'own', admin: 'manage' };
      res.tenantScoped = true;
      confidence = strong ? 'high' : 'medium';
      evidence = `${strong ? `${userOwned.where} uses` : 'resource name matches'} table ${userOwned.table.name}, which has owner column ${col} (${userOwned.table.file}:${userOwned.table.line}): each user only their own rows`;
      res._why = `table ${userOwned.table.name} has an owner column (${col}) → each user only their own rows`;
    } else if (tenantOwned) {
      const col = tenantOwned.table.ownerColumns.find((o) => o.kind === 'tenant')!.column;
      res.access = { anonymous: 'none', user: 'manage', admin: 'manage' };
      res.tenantScoped = true;
      confidence = strong ? 'medium' : 'low';
      evidence = `${strong ? `${tenantOwned.where} uses` : 'resource name matches'} table ${tenantOwned.table.name}, which has tenant column ${col} (${tenantOwned.table.file}:${tenantOwned.table.line}): members share rows inside their own tenant`;
      res._why = `table ${tenantOwned.table.name} is scoped by ${col} → users see their own tenant's rows only`;
    } else if (candidates.length) {
      const c = candidates[0]!;
      confidence = kind === 'catalog' ? 'medium' : 'low';
      evidence = `${c.where ? `${c.where} uses` : 'resource name matches'} table ${c.table.name}, which has no owner column (${c.table.file}:${c.table.line}): nothing in the schema ties rows to a user`;
    } else {
      evidence = model.tables.length
        ? 'no table found for these routes in the data model; the access level is a guess from the route name'
        : 'no data model found; the access level is a guess from the route name';
    }
    res.confidence = confidence;
    res.evidence = evidence;

    const final = kindOf(res);
    if (final === 'admin') admin += texts.length;
    if (res.access.anonymous === 'none') needLogin += texts.length;
  }

  const ownerTables = model.tables.filter((t) => t.ownerColumns.length > 0);
  const summary = `${plural(byKey.size, 'route', 'routes')}, ${needLogin} need login, ${admin} admin, ${plural(ownerTables.length, 'table', 'tables')} with an owner column`;
  policy._summary = summary;
  if (ownerTables.length) {
    policy._dataModel = ownerTables.map((t) => ({
      table: t.name,
      ownerColumns: t.ownerColumns.map((o) => o.column),
      defined: `${t.file}:${t.line}`,
      source: t.source,
    }));
  }
  return { summary };
}

/** `policy init` body: route draft + data model, written to `.deployready.json` (or returned with `print`). */
export async function runPolicyInit(root: string, routes: Route[], opts: PolicyDraftOptions = {}): Promise<PolicyDraftResult> {
  // Reuse the route-only draft (also validates the existing config file, keeps its other keys and identities).
  const base = await initPolicy(root, routes, { print: true, now: opts.now });
  const file = path.join(root, PROJECT_CONFIG_FILE);
  let existingPolicy = false;
  try {
    const cur = JSON.parse(await fs.readFile(file, 'utf8')) as { active?: { policy?: unknown } };
    existingPolicy = cur.active?.policy !== undefined;
  } catch {
    existingPolicy = false;
  }
  if (existingPolicy && !opts.force && !opts.print) {
    throw new Error(`${PROJECT_CONFIG_FILE} already has an active.policy. Re-run with --force to replace it, or --print to see a fresh draft.`);
  }
  const doc = JSON.parse(base.json) as { active: { policy: Record<string, unknown> } };
  const model = await readDataModel(root);
  const { summary } = await enrichPolicy(doc.active.policy, routes, model, async (rel) => {
    try {
      return await fs.readFile(path.join(root, rel), 'utf8');
    } catch {
      return null;
    }
  });
  const json = `${JSON.stringify(doc, null, 2)}\n`;
  const out = { file, json, resources: base.resources, excluded: base.excluded, summary };
  if (opts.print) return { ...out, written: false };
  const tmp = `${file}.tmp-${process.pid}`;
  await fs.writeFile(tmp, json, { mode: 0o644 });
  await fs.rename(tmp, file);
  return { ...out, written: true };
}
