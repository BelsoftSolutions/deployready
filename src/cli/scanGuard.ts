/**
 * The first-run mistake: `npx deployready` typed in the home folder (or "/") reads every file the
 * user has and looks like a hang. Say what to do instead. CI containers are exempt (some set HOME
 * to the workspace), and DEPLOYREADY_SCAN_HOME=1 overrides.
 */
import { resolve } from 'node:path';
import { unsafeRootReason } from '../mcp/roots';
import { selfCommand } from '../utils/selfCommand';

/** Commands whose `[path]` argument is a project to read. `mcp` has its own guard. */
const SCANNING = new Set(['quick', 'analyze', 'interactive', 'report', 'badge', 'sbom', 'policy init']);

export function scanRefusal(command: string, target: string, env: NodeJS.ProcessEnv = process.env, home?: string): string | undefined {
  if (!SCANNING.has(command)) return undefined;
  const ci = env['CI'];
  if ((ci && ci !== 'false' && ci !== '0') || env['DEPLOYREADY_SCAN_HOME'] === '1') return undefined;
  const reason = unsafeRootReason(target, home);
  if (!reason) return undefined;
  const self = selfCommand(undefined, env);
  const sub = command === 'quick' ? '' : ` ${command}`;
  return [
    `Not scanning ${resolve(target)}: it is ${reason}, not a project, so this would read every file in it.`,
    `Go to your project first:  cd your-project  then  ${self}${sub}`,
    `Or name it:  ${self}${sub} path/to/your-project`,
    'To scan this folder anyway, set DEPLOYREADY_SCAN_HOME=1.',
  ].join('\n');
}
