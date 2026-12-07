/**
 * Optional, lazily-installed Playwright runtime (0.8.2).
 *
 * Playwright + Chromium are a few hundred MB, so they are NOT a dependency of
 * the base package: a static scan, `--active` with tokens, and the Supabase
 * session login never load them. Only the browser-driven commands (`auth
 * record`, `auth login`, `auth magic-link`, `auth supabase --verify-in-browser`)
 * call `loadPlaywright`, which:
 *
 *   1. uses a Playwright the project (or a global install) already has;
 *   2. else uses DeployReady's own runtime folder (~/.deployready/runtime, or
 *      $DEPLOYREADY_RUNTIME_DIR) if a previous run installed it there;
 *   3. else installs it there: only with `--install-browser` (or
 *      DEPLOYREADY_INSTALL_BROWSER=1), or after a yes on an interactive prompt.
 *      Non-interactive runs (CI, pipes) never install anything silently; they
 *      stop with the exact commands to run.
 *
 * The install never touches the user's project (no package.json change) and
 * runs `npm` and Playwright's own CLI without a shell.
 */
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { createRequire } from 'module';

/** Playwright major line DeployReady installs into its runtime folder. */
export const PLAYWRIGHT_SPEC = 'playwright@^1.49.0';

export type InstallMode = 'auto' | 'prompt' | 'never';

export interface RuntimeDeps {
  /** require() used for the project/global lookup (tests replace it). */
  requireFn?: (id: string) => unknown;
  /** Runs a command without a shell; returns the exit status. */
  run?: (cmd: string, args: string[], opts: { cwd: string; env: NodeJS.ProcessEnv }) => number | null;
  /** Asks the user yes/no (only called when interactive). */
  confirm?: (question: string) => Promise<boolean>;
  isTTY?: boolean;
  env?: NodeJS.ProcessEnv;
  log?: (msg: string) => void;
}

export function runtimeDir(env: NodeJS.ProcessEnv = process.env): string {
  const custom = env.DEPLOYREADY_RUNTIME_DIR?.trim();
  return custom ? path.resolve(custom) : path.join(os.homedir(), '.deployready', 'runtime');
}

/** Install mode from the flag and the environment (flag wins). */
export function resolveInstallMode(flag: boolean | undefined, env: NodeJS.ProcessEnv = process.env): InstallMode {
  if (flag === true) return 'auto';
  const v = (env.DEPLOYREADY_INSTALL_BROWSER ?? '').trim().toLowerCase();
  if (v === '1' || v === 'true' || v === 'yes') return 'auto';
  if (v === '0' || v === 'false' || v === 'no') return 'never';
  return 'prompt';
}

export const INSTALL_HINT =
  'Playwright is not installed (it is optional and only needed for browser logins). Re-run with --install-browser to let DeployReady install it into ~/.deployready/runtime, or install it yourself: `npm install playwright && npx playwright install chromium`.';

function defaultRun(cmd: string, args: string[], opts: { cwd: string; env: NodeJS.ProcessEnv }): number | null {
  const bin = process.platform === 'win32' && cmd === 'npm' ? 'npm.cmd' : cmd;
  return spawnSync(bin, args, { cwd: opts.cwd, env: opts.env, stdio: 'inherit', shell: false }).status;
}

async function defaultConfirm(question: string): Promise<boolean> {
  const { default: inquirer } = (await import('inquirer')) as unknown as { default: { prompt: (q: unknown) => Promise<{ ok: boolean }> } };
  const { ok } = await inquirer.prompt([{ type: 'confirm', name: 'ok', message: question, default: false }]);
  return ok;
}

function fromRuntime(dir: string): unknown {
  const pkg = path.join(dir, 'package.json');
  if (!fs.existsSync(pkg)) return null;
  try {
    return createRequire(pkg)('playwright');
  } catch {
    return null;
  }
}

/** Find an already-installed Playwright, or null. Never installs. */
export function findPlaywright(deps: RuntimeDeps = {}): unknown {
  const req = deps.requireFn ?? ((id: string) => require(id));
  try {
    return req('playwright');
  } catch {
    /* not in the project or globally */
  }
  return fromRuntime(runtimeDir(deps.env ?? process.env));
}

/** Install Playwright + Chromium into DeployReady's runtime folder. Throws on failure. */
export function installPlaywright(deps: RuntimeDeps = {}): void {
  const env = deps.env ?? process.env;
  const dir = runtimeDir(env);
  const run = deps.run ?? defaultRun;
  const log = deps.log ?? (() => {});
  fs.mkdirSync(dir, { recursive: true });
  const pkg = path.join(dir, 'package.json');
  if (!fs.existsSync(pkg)) fs.writeFileSync(pkg, JSON.stringify({ name: 'deployready-runtime', private: true, description: 'Optional browser runtime installed by DeployReady' }, null, 2));
  log(`Installing ${PLAYWRIGHT_SPEC} into ${dir} (one time, not added to your project)…`);
  const npm = run('npm', ['install', '--no-audit', '--no-fund', '--save-exact', PLAYWRIGHT_SPEC], { cwd: dir, env });
  if (npm !== 0) throw new Error(`Installing Playwright failed (npm exit ${String(npm)}). ${INSTALL_HINT}`);
  installChromium(deps);
}

/** Download the Chromium build that matches the installed Playwright. */
export function installChromium(deps: RuntimeDeps = {}): void {
  const env = deps.env ?? process.env;
  const dir = runtimeDir(env);
  const run = deps.run ?? defaultRun;
  const cli = path.join(dir, 'node_modules', 'playwright', 'cli.js');
  let entry = cli;
  if (!fs.existsSync(cli)) {
    try {
      entry = require.resolve('playwright/cli.js');
    } catch {
      throw new Error('Playwright is not installed, so Chromium cannot be downloaded. Re-run with --install-browser.');
    }
  }
  const args = [entry, 'install', 'chromium'];
  (deps.log ?? (() => {}))('Downloading Chromium for Playwright…');
  const st = run(process.execPath, args, { cwd: dir, env });
  if (st !== 0) throw new Error(`Downloading Chromium failed (exit ${String(st)}). Run \`npx playwright install chromium\` yourself, then retry.`);
}

/**
 * Load Playwright, installing it first when allowed. `mode`:
 *   auto    install without asking (--install-browser)
 *   prompt  ask when interactive; never install in a non-interactive run
 *   never   never install
 */
export async function loadPlaywright(mode: InstallMode = 'prompt', deps: RuntimeDeps = {}): Promise<unknown> {
  const found = findPlaywright(deps);
  if (found) return found;
  const interactive = deps.isTTY ?? Boolean(process.stdin.isTTY && process.stdout.isTTY);
  let ok = mode === 'auto';
  if (!ok && mode === 'prompt' && interactive) {
    ok = await (deps.confirm ?? defaultConfirm)('Browser login needs Playwright + Chromium (~150 MB download, installed once into ~/.deployready/runtime, not into your project). Install now?');
  }
  if (!ok) throw new Error(INSTALL_HINT);
  installPlaywright(deps);
  const after = fromRuntime(runtimeDir(deps.env ?? process.env));
  if (!after) throw new Error(`Playwright was installed but could not be loaded from ${runtimeDir(deps.env ?? process.env)}. ${INSTALL_HINT}`);
  return after;
}

/** True when a launch error means the browser binary is missing (fixable with `playwright install`). */
export function isMissingBrowserError(err: unknown): boolean {
  return /Executable doesn't exist|browserType\.launch: .*(?:not found|no such file)|please run the following command to download new browsers/i.test(String((err as Error)?.message ?? err));
}
