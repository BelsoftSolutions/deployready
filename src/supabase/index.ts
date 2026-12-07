/**
 * Supabase module entry point: static checks always (no network); live checks
 * only with --supabase, behind the ownership gate (guard.ts) and a consent
 * prompt (skipped by --yes). Credentials come from flags or env vars and are
 * never printed.
 */
import inquirer from 'inquirer';
import { logger } from '../utils/logger';
import { redact } from '../utils/redact';
import { SupabaseHttp, type Transport } from './http';
import { checkOwnership } from './guard';
import { classifyKey, normalizeProjectUrl, projectRefFromUrl } from './keys';
import { runLiveChecks, type TestUser } from './live';
import { scanSupabaseStatic, type DetectedSupabase, type StaticResult } from './static';
import { compareDrift, driftFindings, isDbUrl, maskDbUrl, readCatalog, withReadOnlyDb, type LiveCatalog } from './drift';
import { replayMigrations } from '../analysis/postgres/model';
import { loadRlsConfig } from '../analysis/postgres/config';
import { DEFAULT_EXPOSED } from '../analysis/postgres/access';
import { parseFunctionsToml } from './edgeFunctions';
import { fetchHostedSnapshot, hostedFindings, hostedSkippedNote, resolveHostedToken, resolveProjectRef } from './advisors';
import { fetchDeployedFunctions, findDeployedExport, jwtDriftFindings, readDeployedExport, type DeployedFunction } from './jwtDrift';
import * as fsp from 'fs/promises';
import * as nodePath from 'path';
import type { CoverageState, Finding } from '../types';
import type { CrossUserOutcome } from './live';

export interface SupabaseOptions {
  /** Run the live (network) checks. */
  live?: boolean;
  url?: string;
  anonKey?: string;
  serviceKey?: string;
  accessToken?: string;
  /** Opt-in two-user cross-read test (users from env). */
  crossUser?: boolean;
  /** Minimum ms between requests (default 250). */
  delayMs?: number;
  /**
   * Drift check: a read-only Postgres connection string you own (`--supabase-db-url <url>`), or
   * `true` to take it from $SUPABASE_DB_URL (`--supabase-db-url` without a value).
   */
  dbUrl?: string | boolean;
  /**
   * Edge Function JWT drift: a recorded export file (`--deployed-functions <file>`), or `true` to ask the Management API with the
   * access token (SUPABASE_ACCESS_TOKEN). A `deployed-functions.json` in the project is used without any flag. No service-role key needed.
   */
  deployedFunctions?: string | boolean;
  /** Hosted advisories (`--supabase-hosted`): auth settings, Postgres upgrade, security advisors via the Management API, read-only. */
  hosted?: boolean;
  /** Hosted project ref (`--project-ref`); otherwise taken from config.toml, the project URL or supabase/.temp. */
  projectRef?: string;
  /** NAME of the env var holding the access token (`--supabase-token-env`); the default is SUPABASE_ACCESS_TOKEN. */
  tokenEnv?: string;
  /** `--offline`: no network, so hosted checks are skipped. */
  offline?: boolean;
}

export interface Credentials {
  url?: string;
  anonKey?: string;
  serviceKey?: string;
  accessToken?: string;
  users?: { a: TestUser; b: TestUser };
}

export interface SupabaseRunDeps {
  env?: NodeJS.ProcessEnv;
  transport?: Transport;
  managementTransport?: Transport;
  /** Test hook: Management API origin (a loopback mock server). */
  managementOrigin?: string;
  /** Asked once ownership is proven, before any data-plane request. */
  confirm?: (target: string, mode: string) => Promise<boolean>;
  /** Test hook: returns the live catalog instead of connecting with `pg`. */
  readCatalog?: (dbUrl: string, schemas: string[]) => Promise<LiveCatalog>;
}

export interface SupabaseRunResult {
  staticFindings: Finding[];
  liveFindings: Finding[];
  /** User-facing lines (never contain secrets). */
  notes: string[];
  /** True when live checks were requested but the ownership gate refused. */
  refused?: boolean;
  /** A Supabase project (URL, migrations or static findings) was found. */
  detected?: boolean;
  /** Live checks ran to the end. */
  liveRan?: boolean;
  /** Live checks were declined at the prompt. */
  declined?: boolean;
  /** Edge Function check outcome (static). */
  edge?: StaticResult['edgeFunctions'];
  /** Drift check outcome: undefined when not requested. */
  drift?: { state: 'passed' | 'failed' | 'untested'; reason: string };
  driftFindings?: Finding[];
  /** Edge Function verify_jwt drift outcome: undefined when not requested and no export file exists. */
  jwtDrift?: { state: 'passed' | 'failed' | 'untested'; reason: string };
  /** Two-user test: requested at all (even when it could not run), and what it covered. */
  crossUserRequested?: boolean;
  crossUser?: CrossUserOutcome;
}

export const ENV = {
  url: 'SUPABASE_URL',
  anonKey: 'SUPABASE_ANON_KEY',
  serviceKey: 'SUPABASE_SERVICE_ROLE_KEY',
  accessToken: 'SUPABASE_ACCESS_TOKEN',
  dbUrl: 'SUPABASE_DB_URL',
  userAEmail: 'SUPABASE_TEST_USER_A_EMAIL',
  userAPassword: 'SUPABASE_TEST_USER_A_PASSWORD',
  userBEmail: 'SUPABASE_TEST_USER_B_EMAIL',
  userBPassword: 'SUPABASE_TEST_USER_B_PASSWORD',
} as const;

/** Flags win over env vars, which win over what the static scan found in the project. */
export function resolveCredentials(
  opts: SupabaseOptions,
  env: NodeJS.ProcessEnv,
  detected: DetectedSupabase,
): Credentials {
  const pick = (...v: (string | undefined)[]): string | undefined => v.find((x) => x && x.trim())?.trim();
  const creds: Credentials = {
    url: pick(opts.url, env[ENV.url], detected.url),
    anonKey: pick(opts.anonKey, env[ENV.anonKey], detected.anonKey),
    serviceKey: pick(opts.serviceKey, env[ENV.serviceKey]),
    accessToken: pick(opts.accessToken, env[ENV.accessToken]),
  };
  const ae = env[ENV.userAEmail];
  const ap = env[ENV.userAPassword];
  const be = env[ENV.userBEmail];
  const bp = env[ENV.userBPassword];
  if (ae && ap && be && bp) creds.users = { a: { email: ae, password: ap }, b: { email: be, password: bp } };
  return creds;
}

export async function runSupabase(
  projectPath: string,
  opts: SupabaseOptions,
  deps: SupabaseRunDeps = {},
): Promise<SupabaseRunResult> {
  const notes: string[] = [];
  const st = await scanSupabaseStatic(projectPath);
  const { findings: staticFindings, detected } = st;
  const result: SupabaseRunResult = {
    staticFindings,
    liveFindings: [],
    notes,
    detected: Boolean(detected.url || detected.migrationTables.length || detected.sqlFiles || detected.configFiles || staticFindings.length),
    edge: st.edgeFunctions,
  };
  const env = deps.env ?? process.env;
  if (opts.dbUrl) {
    const d = await runDriftStep(projectPath, opts, env, st, deps, notes);
    result.drift = d.coverage;
    result.driftFindings = d.findings;
    if (result.drift.state === 'passed') result.detected = true;
  } else if (env[ENV.dbUrl]) {
    notes.push(`${ENV.dbUrl} is set: pass --supabase-db-url to compare your migrations with the live database (read-only).`);
  }
  const jd = await runJwtDriftStep(projectPath, opts, env, st, deps, notes);
  if (jd) {
    result.jwtDrift = jd.coverage;
    result.driftFindings = [...(result.driftFindings ?? []), ...jd.findings];
    if (jd.coverage.state === 'passed') result.detected = true;
  }
  result.liveFindings.push(...(result.driftFindings ?? []));
  if (opts.hosted) result.liveFindings.push(...(await runHostedStep(projectPath, opts, env, st, deps, notes)));

  if (!opts.live) {
    if (detected.url) {
      notes.push(
        `Supabase project detected (${detected.urlSource}). Run with --supabase to prove what the anon key can read (read-only; needs proof you own the project). See docs/SUPABASE.md.`,
      );
    }
    return result;
  }

  const creds = resolveCredentials(opts, env, detected);
  if (!creds.url) {
    notes.push(`Supabase live checks skipped: no project URL (set ${ENV.url} or --supabase-url).`);
    return result;
  }
  let origin: string;
  try {
    origin = normalizeProjectUrl(creds.url);
  } catch {
    notes.push('Supabase live checks skipped: the project URL is not a valid URL.');
    return result;
  }
  if (!creds.anonKey) {
    notes.push(`Supabase live checks skipped: no anon key (set ${ENV.anonKey} or --supabase-anon-key).`);
    return result;
  }
  const anonInfo = classifyKey(creds.anonKey);
  const ref = projectRefFromUrl(origin);
  if (anonInfo.kind === 'service_role') {
    notes.push('Supabase live checks skipped: the anon key given is actually a service_role key. Pass the public anon key as the anon key.');
    return result;
  }
  if (anonInfo.ref && ref && anonInfo.ref !== ref) {
    notes.push('Supabase live checks skipped: the anon key belongs to a different project than the URL.');
    return result;
  }

  let http: SupabaseHttp;
  try {
    http = new SupabaseHttp({ origin, transport: deps.transport, minIntervalMs: opts.delayMs });
  } catch (err) {
    notes.push(`Supabase live checks skipped: ${(err as Error).message}`);
    return result;
  }

  const gate = await checkOwnership(
    { url: origin, serviceKey: creds.serviceKey, accessToken: creds.accessToken },
    { project: http, managementTransport: deps.managementTransport, minIntervalMs: opts.delayMs },
  );
  if (!gate.allowed) {
    notes.push(`Supabase live checks refused. ${gate.reason}`);
    result.refused = true;
    return result;
  }
  notes.push(`Supabase ownership: ${gate.reason}`);

  if (deps.confirm && !(await deps.confirm(origin, gate.mode ?? ''))) {
    notes.push('Skipping Supabase live checks by your choice.');
    result.declined = true;
    return result;
  }

  let crossUser: { a: TestUser; b: TestUser } | undefined;
  if (opts.crossUser) {
    result.crossUserRequested = true;
    if (creds.users) crossUser = creds.users;
    else {
      const why = `set ${ENV.userAEmail}, ${ENV.userAPassword}, ${ENV.userBEmail} and ${ENV.userBPassword} (two test accounts you own)`;
      result.crossUser = { tested: [], leaked: [], skipped: [], excluded: [], notRun: why };
      notes.push(`Cross-user test NOT run (untested): ${why}.`);
    }
  }
  const rlsCfg = crossUser ? await loadRlsConfig(projectPath).catch(() => ({}) as Awaited<ReturnType<typeof loadRlsConfig>>) : undefined;

  // A service key is only used once the gate has validated it for this project.
  const serviceKey = gate.mode === 'service-role' || gate.mode === 'local' ? creds.serviceKey : undefined;
  const live = await runLiveChecks({
    http,
    anonKey: creds.anonKey,
    serviceKey: serviceKey && classifyKey(serviceKey).kind === 'service_role' ? serviceKey : undefined,
    fallbackTables: detected.migrationTables,
    crossUser,
    ...(rlsCfg
      ? {
          ownerConfig: {
            ...(rlsCfg.ownerColumns ? { ownerColumns: rlsCfg.ownerColumns } : {}),
            ...(rlsCfg.tableOwners ? { tableOwners: rlsCfg.tableOwners } : {}),
            ...(rlsCfg.publicTables ? { publicTables: rlsCfg.publicTables } : {}),
          },
        }
      : {}),
  });
  if (live.crossUser) result.crossUser = live.crossUser;
  result.liveFindings.push(...live.findings);
  result.liveRan = true;
  notes.push(...live.notes);
  notes.push(
    `Supabase live checks done: ${live.tablesChecked} table(s), ${http.sent} request(s), ${live.findings.length} finding(s). Read-only; no writes were made.`,
  );
  return result;
}

/** Drift: replay the migrations, read the live catalog read-only, compare. Never throws. */
async function runDriftStep(
  projectPath: string,
  opts: SupabaseOptions,
  env: NodeJS.ProcessEnv,
  st: StaticResult,
  deps: SupabaseRunDeps,
  notes: string[],
): Promise<{ coverage: NonNullable<SupabaseRunResult['drift']>; findings: Finding[] }> {
  const url = typeof opts.dbUrl === 'string' ? opts.dbUrl.trim() : (env[ENV.dbUrl] ?? '').trim();
  const skip = (reason: string): { coverage: NonNullable<SupabaseRunResult['drift']>; findings: Finding[] } => {
    notes.push(`Supabase drift check skipped: ${reason}`);
    return { coverage: { state: 'untested', reason }, findings: [] };
  };
  if (!url) return skip(`no connection string (pass --supabase-db-url <url> or set ${ENV.dbUrl}).`);
  if (!isDbUrl(url)) return skip('the connection string is not a postgres:// URL.');
  const sql = (st.sql ?? []).map((f) => ({ relPath: f.relPath, source: f.source }));
  if (!sql.length) return skip('no SQL migrations in the project to compare with.');
  const where = maskDbUrl(url);
  if (deps.confirm && !(await deps.confirm(where, 'read-only database connection'))) {
    return { coverage: { state: 'untested', reason: 'Declined at the prompt.' }, findings: [] };
  }
  try {
    const cfg = await loadRlsConfig(projectPath);
    const schemas = cfg.exposedSchemas ?? DEFAULT_EXPOSED;
    const catalog = deps.readCatalog ? await deps.readCatalog(url, schemas) : await withReadOnlyDb(url, (q) => readCatalog(q, schemas));
    const issues = compareDrift(replayMigrations(sql), catalog, cfg);
    notes.push(`Supabase drift check done against ${where}: ${catalog.tables.length} table(s), ${catalog.policies.length} policy(ies), ${issues.length} difference(s). Read-only; nothing was written.`);
    return {
      coverage: { state: 'passed', reason: `Migrations (${sql.length} SQL file(s)) compared with the live catalog of ${where}, read-only.` },
      findings: driftFindings(issues, url),
    };
  } catch (err) {
    const msg = redact(((err as Error).message || 'connection failed').replace(url, where));
    notes.push(`Supabase drift check failed: ${msg}`);
    return { coverage: { state: 'failed', reason: `Drift check errored: ${msg}` }, findings: [] };
  }
}

/** JWT drift: repo config.toml vs the deployed functions (Management API with an access token, or a recorded export). Never throws. */
async function runJwtDriftStep(
  projectPath: string,
  opts: SupabaseOptions,
  env: NodeJS.ProcessEnv,
  st: StaticResult,
  deps: SupabaseRunDeps,
  notes: string[],
): Promise<{ coverage: NonNullable<SupabaseRunResult['jwtDrift']>; findings: Finding[] } | undefined> {
  const fileOpt = typeof opts.deployedFunctions === 'string' ? opts.deployedFunctions : undefined;
  const exportFile = fileOpt ? nodePath.resolve(projectPath, fileOpt) : opts.deployedFunctions === true ? undefined : await findDeployedExport(projectPath);
  if (!exportFile && opts.deployedFunctions !== true) return undefined;
  const fail = (state: 'failed' | 'untested', reason: string): { coverage: NonNullable<SupabaseRunResult['jwtDrift']>; findings: Finding[] } => {
    notes.push(`Supabase JWT drift check ${state === 'failed' ? 'failed' : 'skipped'}: ${reason}`);
    return { coverage: { state, reason }, findings: [] };
  };
  let deployed: DeployedFunction[];
  let origin: string;
  try {
    if (exportFile) {
      deployed = await readDeployedExport(exportFile);
      origin = `recorded export ${nodePath.basename(exportFile)}`;
    } else {
      const token = (opts.accessToken ?? env[ENV.accessToken] ?? '').trim();
      if (!token) return fail('untested', `no access token (set ${ENV.accessToken} to a personal access token, or pass --deployed-functions <file> with a recorded export).`);
      const url = opts.url ?? env[ENV.url] ?? st.detected.url;
      let ref = url ? projectRefFromUrl(normalizeProjectUrl(url)) : undefined;
      if (!ref) ref = (await fsp.readFile(nodePath.join(projectPath, 'supabase', '.temp', 'project-ref'), 'utf8').catch(() => '')).trim() || undefined;
      if (!ref) return fail('untested', 'could not tell which hosted project to ask (no project URL or supabase/.temp/project-ref).');
      deployed = await fetchDeployedFunctions(ref, token, { transport: deps.managementTransport, origin: deps.managementOrigin });
      origin = `the Management API (project ${ref})`;
    }
    let toml = '';
    let tomlRel = 'supabase/config.toml';
    try {
      toml = await fsp.readFile(nodePath.join(projectPath, 'supabase', 'config.toml'), 'utf8');
    } catch {
      tomlRel = 'supabase/config.toml';
    }
    const findings = jwtDriftFindings(tomlRel, parseFunctionsToml(toml), deployed, origin);
    notes.push(`Supabase JWT drift check done against ${origin}: ${deployed.length} deployed function(s), ${findings.length} drifted. Read-only; no service-role key used.`);
    return { coverage: { state: 'passed', reason: `verify_jwt of ${deployed.length} deployed function(s) from ${origin} compared with supabase/config.toml (no service-role key).` }, findings };
  } catch (err) {
    return fail('failed', redact((err as Error).message || 'could not read the deployed functions'));
  }
}

/** Hosted advisories (opt-in). Never throws; without a token, a ref or a network it leaves one info note. */
async function runHostedStep(
  projectPath: string,
  opts: SupabaseOptions,
  env: NodeJS.ProcessEnv,
  st: StaticResult,
  deps: SupabaseRunDeps,
  notes: string[],
): Promise<Finding[]> {
  const skip = (reason: string): Finding[] => {
    notes.push(`Supabase hosted checks skipped: ${reason}`);
    return [hostedSkippedNote(reason)];
  };
  if (opts.offline) return skip('--offline (they need the Supabase Management API).');
  const { token, error } = resolveHostedToken(env, { tokenEnv: opts.tokenEnv, accessToken: opts.accessToken });
  if (!token) return skip(error ?? 'no access token.');
  try {
    const ref = await resolveProjectRef(projectPath, opts.projectRef, opts.url ?? st.detected.url, env[ENV.url]);
    if (!ref) return skip('could not tell which hosted project to ask (pass --project-ref, or keep the project URL or supabase/.temp/project-ref in the project).');
    const source = `The Management API (project ${ref})`;
    const snap = await fetchHostedSnapshot(ref, token, { transport: deps.managementTransport, origin: deps.managementOrigin });
    const findings = hostedFindings(snap, source);
    const missing = snap.unavailable.map((u) => `${u.endpoint}: ${u.reason}`);
    notes.push(`Supabase hosted checks done against project ${ref}: ${findings.length} advisory finding(s).${missing.length ? ` Not readable: ${missing.join('; ')}.` : ''} Read-only; no service-role key used.`);
    return findings;
  } catch (err) {
    return skip(redact((err as Error).message || 'the Management API could not be read.'));
  }
}

/** Orchestrator hook: runs the module with terminal prompts and logging. Never throws. */
export async function supabaseStep(
  projectPath: string,
  opts: { supabase?: SupabaseOptions; yes?: boolean; json?: boolean },
): Promise<{ staticFindings: Finding[]; liveFindings: Finding[]; coverage?: SupabaseCoverage }> {
  const say = (msg: string): void => (opts.json ? logger.stderr(msg) : logger.info(msg));
  try {
    const res = await runSupabase(projectPath, opts.supabase ?? {}, {
      confirm: opts.yes
        ? undefined
        : async (target, mode) => {
            const { ok } = await inquirer.prompt<{ ok: boolean }>([
              {
                type: 'confirm',
                name: 'ok',
                message: `Run read-only Supabase checks against ${target} (ownership: ${mode})? Counts rows visible to the anon key; no data is downloaded, nothing is written.`,
                default: true,
              },
            ]);
            return ok;
          },
    });
    for (const n of res.notes) (res.refused ? logger.warn : say)(redact(n));
    return { staticFindings: res.staticFindings, liveFindings: res.liveFindings, coverage: supabaseCoverage(res, Boolean(opts.supabase?.live), Boolean(opts.supabase?.dbUrl)) };
  } catch (err) {
    const msg = redact((err as Error).message);
    logger.warn(`Supabase checks failed: ${msg}`);
    // A crashed step is never a pass: both areas report the error.
    return {
      staticFindings: [],
      liveFindings: [],
      coverage: {
        static: { state: 'failed', reason: `Supabase checks errored: ${msg}` },
        live: opts.supabase?.live
          ? { state: 'failed', reason: `Supabase checks errored: ${msg}`, requested: true }
          : { state: 'untested', reason: 'Opt-in (--supabase); not run.' },
        drift: opts.supabase?.dbUrl
          ? { state: 'failed', reason: `Supabase checks errored: ${msg}`, requested: true }
          : { state: 'untested', reason: 'Opt-in (--supabase-db-url); not run.' },
      },
    };
  }
}

export interface SupabaseCoverage {
  static: { state: CoverageState; reason: string };
  live: { state: CoverageState; reason: string; requested?: boolean };
  drift: { state: CoverageState; reason: string; requested?: boolean };
}

/** Coverage of the Supabase areas from one run's result. */
export function supabaseCoverage(res: SupabaseRunResult, liveRequested: boolean, driftRequested = false): SupabaseCoverage {
  const edge = res.edge;
  const edgeText = edge?.checked
    ? ` Edge Functions: ${edge.checked} with verify_jwt = false checked for auth.`
    : '';
  const missing = edge?.missing.length ? ` Not checked (code not found): ${edge.missing.join(', ')}.` : '';
  let stat: SupabaseCoverage['static'] = res.detected
    ? { state: 'passed', reason: `Supabase migrations and client usage checked statically.${edgeText}${missing}` }
    : { state: 'not-applicable', reason: 'No Supabase project detected.' };
  if (edge?.error) stat = { state: 'failed', reason: `Edge Function check errored: ${redact(edge.error)}` };
  const drift: SupabaseCoverage['drift'] = res.jwtDrift ? combineDrift(res, driftRequested) : !driftRequested
    ? res.detected
      ? { state: 'untested', reason: 'Opt-in (--supabase-db-url); not run.' }
      : { state: 'not-applicable', reason: 'No Supabase project detected.' }
    : { ...(res.drift ?? { state: 'untested', reason: 'Drift check did not run.' }), requested: true };
  let live: SupabaseCoverage['live'];
  if (!liveRequested) {
    live = res.detected
      ? { state: 'untested', reason: 'Opt-in (--supabase); not run.' }
      : { state: 'not-applicable', reason: 'No Supabase project detected.' };
  } else if (res.liveRan) {
    live = { state: 'passed', reason: 'Read-only live checks ran against the owned project.', requested: true };
    // The two-user test never makes this area "passed" by being skipped: anything it did not test is said, and an
    // incomplete test leaves the area untested (0.8.1 reported "passed" while every owner table was silently skipped).
    if (res.crossUserRequested) {
      const cu = res.crossUser;
      const skippedAll = cu?.skipped ?? [];
      // Name the first 8; never drop the rest silently (the count is always given).
      const skippedText = `${skippedAll.slice(0, 8).map((x) => `${redact(x.table)} (${x.reason})`).join('; ')}${skippedAll.length > 8 ? `; … +${skippedAll.length - 8} more (all are listed in the scan notes)` : ''}`;
      if (!cu || cu.notRun) {
        live = { state: 'untested', reason: `Read-only anon checks ran, but the two-user test did NOT run: ${cu?.notRun ?? 'no result'}.`, requested: true };
      } else if (cu.leaked.length) {
        live = { state: 'failed', reason: `Two-user test: user A could read user B's rows in ${cu.leaked.map((t) => redact(t)).join(', ')}.${cu.skipped.length ? ` ${cu.skipped.length} table(s) NOT tested: ${skippedText}.` : ''}`, requested: true };
      } else if (cu.tested.length === 0 || cu.skipped.length) {
        live = {
          state: 'untested',
          reason: `Read-only anon checks ran; the two-user test is incomplete: ${cu.tested.length} table(s) tested clean, ${cu.skipped.length} NOT tested${skippedText ? `: ${skippedText}` : ''}. Seed rows for user B or set supabase.ownerColumns / tableOwners in .deployready.json.`,
          requested: true,
        };
      } else {
        live = { state: 'passed', reason: `Read-only live checks ran; the two-user test covered ${cu.tested.length} table(s) with no cross-user read${cu.excluded.length ? ` (${cu.excluded.length} excluded by config)` : ''}.`, requested: true };
      }
    }
  } else if (res.declined) {
    live = { state: 'untested', reason: 'Declined at the prompt.', requested: false };
  } else {
    const why = res.notes.find((n) => /skipped|refused/i.test(n)) ?? 'Live checks did not run.';
    live = { state: 'untested', reason: why, requested: true };
  }
  return { static: stat, live, drift };
}

/** Drift area when the Edge Function JWT drift ran (alone, or next to the database drift check). Honest about what did not run. */
function combineDrift(res: SupabaseRunResult, dbRequested: boolean): SupabaseCoverage['drift'] {
  const jwt = res.jwtDrift!;
  if (!dbRequested) {
    return { state: jwt.state, reason: `${jwt.reason} Schema drift (migrations vs live database) not run: opt-in with --supabase-db-url.`, requested: true };
  }
  const db = res.drift ?? { state: 'untested' as const, reason: 'Drift check did not run.' };
  const state = [jwt.state, db.state].includes('failed') ? 'failed' : [jwt.state, db.state].includes('untested') ? 'untested' : 'passed';
  return { state, reason: `${db.reason} ${jwt.reason}`, requested: true };
}
