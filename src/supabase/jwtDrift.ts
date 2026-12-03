/**
 * Edge Function JWT drift: compare `verify_jwt` in supabase/config.toml with what is actually deployed.
 *
 * Deployed state comes from (a) the Supabase Management API (`GET /v1/projects/{ref}/functions`) with a user access token
 * (SUPABASE_ACCESS_TOKEN, a personal access token; it needs read access to the project's functions, nothing else), or (b) a recorded
 * export file (`--deployed-functions <file>` or a checked-in `deployed-functions.json`), which is what CI uses. Neither needs the
 * database service-role key. Live RLS proofs are a separate check and may need a higher privilege.
 */
import * as fs from 'fs/promises';
import * as path from 'path';
import { makeFinding } from '../utils/finding';
import type { Finding } from '../types';
import { SupabaseHttp, type Transport } from './http';
import type { FunctionConfig } from './edgeFunctions';

export const MANAGEMENT_API = 'https://api.supabase.com';

export interface DeployedFunction {
  slug: string;
  verifyJwt: boolean | undefined;
}

/** Accepts the Management API list (`[{ slug, name, verify_jwt }]`), `{ functions: [...] }`, or a `{ slug: verify_jwt }` map. */
export function parseDeployedFunctions(raw: unknown): DeployedFunction[] {
  const list: unknown = Array.isArray(raw) ? raw : raw && typeof raw === 'object' && Array.isArray((raw as { functions?: unknown }).functions) ? (raw as { functions: unknown[] }).functions : null;
  const out: DeployedFunction[] = [];
  if (list) {
    for (const f of list as Record<string, unknown>[]) {
      if (!f || typeof f !== 'object') continue;
      const slug = String(f.slug ?? f.name ?? '');
      if (!slug) continue;
      const v = f.verify_jwt ?? f.verifyJwt;
      out.push({ slug, verifyJwt: typeof v === 'boolean' ? v : undefined });
    }
    return out;
  }
  if (raw && typeof raw === 'object') {
    for (const [slug, v] of Object.entries(raw as Record<string, unknown>)) if (typeof v === 'boolean') out.push({ slug, verifyJwt: v });
  }
  return out;
}

export async function readDeployedExport(file: string): Promise<DeployedFunction[]> {
  return parseDeployedFunctions(JSON.parse(await fs.readFile(file, 'utf8')));
}

/** `deployed-functions.json` at the project root or in supabase/. */
export async function findDeployedExport(root: string): Promise<string | undefined> {
  for (const p of [path.join(root, 'deployed-functions.json'), path.join(root, 'supabase', 'deployed-functions.json')]) {
    try {
      await fs.access(p);
      return p;
    } catch {
      /* next */
    }
  }
  return undefined;
}

export async function fetchDeployedFunctions(ref: string, accessToken: string, deps: { transport?: Transport; origin?: string } = {}): Promise<DeployedFunction[]> {
  const http = new SupabaseHttp({ origin: deps.origin ?? MANAGEMENT_API, transport: deps.transport, minIntervalMs: 0, maxRequests: 3 });
  const res = await http.request({ method: 'GET', path: `/v1/projects/${encodeURIComponent(ref)}/functions`, headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' } });
  if (res.status === 401 || res.status === 403) throw new Error(`the Management API refused the access token (HTTP ${res.status}); use a personal access token that can read this project`);
  if (res.status !== 200) throw new Error(`the Management API answered HTTP ${res.status}`);
  let body: unknown;
  try {
    body = JSON.parse(res.bodyText);
  } catch {
    throw new Error('the Management API answer was not JSON');
  }
  return parseDeployedFunctions(body);
}

/** One finding per function whose deployed verify_jwt is off while the repo intends it on (config.toml says true or is silent: the default is true). */
export function jwtDriftFindings(tomlRelPath: string, configs: FunctionConfig[], deployed: DeployedFunction[], source: string): Finding[] {
  const byName = new Map(configs.map((c) => [c.name, c]));
  const out: Finding[] = [];
  for (const d of deployed) {
    if (d.verifyJwt !== false) continue;
    const cfg = byName.get(d.slug);
    const intended = cfg?.verifyJwt ?? true;
    if (!intended) continue; // the repo already says false: the code-level checks cover it
    out.push(
      makeFinding({
        rule: 'supabase-jwt-drift',
        title: `Edge Function "${d.slug}" is deployed with JWT verification off, but the repo ${cfg ? 'says it is on' : 'leaves it at the default (on)'}`,
        severity: 'warning',
        category: 'security',
        source: 'static',
        file: tomlRelPath,
        line: cfg?.line,
        owasp: 'A05:2025',
        cwe: 'CWE-1188',
        description:
          `${source} reports verify_jwt = false for "${d.slug}" on the hosted project, weaker than ${tomlRelPath} (${cfg ? `[functions.${d.slug}] verify_jwt = true` : 'no [functions.' + d.slug + '] entry, so the default true applies'}). ` +
          'The next review of the repo will look safe while the live function accepts requests with no token at all. If the code does not authenticate the caller itself, anyone on the internet can invoke it.',
        recommendation: `Redeploy with the config you intend (supabase functions deploy ${d.slug}, which reads verify_jwt from config.toml, or remove the --no-verify-jwt flag from your deploy script), then re-run this check. If the function must be public, set verify_jwt = false in config.toml so the repo matches, and authenticate the caller in code.`,
        evidence: `deployed: ${d.slug} verify_jwt=false (${source})`,
      }),
    );
  }
  return out;
}
