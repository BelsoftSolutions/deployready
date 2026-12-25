/**
 * `deployready telemetry on|off|status|reset` and the after-scan hook (docs/TELEMETRY.md).
 * Usage stats are opt-in and off by default; see src/telemetry/telemetry.ts for every condition that disables them.
 */
import type { Command } from 'commander';
import { Orchestrator } from '../core/Orchestrator';
import { logger } from '../utils/logger';
import { PING_COMMANDS, type PingCommand } from '../telemetry/payload';
import { TELEMETRY_URL, afterScan, resetInstallId, setTelemetry, telemetryStatus, telemetryUrl, type ScanInfo } from '../telemetry/telemetry';
import { hint } from '../utils/selfCommand';

let last: ScanInfo | undefined;
let installed = false;

/** Remember the summary and duration of the scan this process runs (numbers only), for the after-scan hook. */
function captureScans(): void {
  if (installed) return;
  installed = true;
  const original = Orchestrator.analyze.bind(Orchestrator);
  Orchestrator.analyze = (async (...args: Parameters<typeof original>) => {
    const t0 = Date.now();
    const report = await original(...args);
    last = { command: 'analyze', report: { summary: report.summary, release: report.release }, durationMs: Date.now() - t0 };
    return report;
  }) as typeof Orchestrator.analyze;
}

/** Map the command that just ran to a ping command name, or undefined when it is not a scan we report. */
export function pingCommandFor(name: string, opts: { ci?: boolean; deep?: boolean }): PingCommand | undefined {
  if (name === 'quick') return opts.ci ? 'ci' : opts.deep ? 'deep' : 'quick';
  return (PING_COMMANDS as readonly string[]).includes(name) && name !== 'mcp' ? (name as PingCommand) : undefined;
}

export function registerTelemetry(program: Command): void {
  captureScans();

  const t = program.command('telemetry').description('Anonymous usage stats: off by default, opt in with `telemetry on` (docs/TELEMETRY.md)');
  t.command('on').description('Turn anonymous usage stats on').action(async () => {
    const s = await setTelemetry(true);
    logger.success(hint('Usage stats are on. Each scan sends one small anonymous ping (no code, paths or finding text); `deployready telemetry off` stops it.'));
    logger.info(`Install id: ${s.installId}`);
    const st = await telemetryStatus();
    if (st.blockedBy) logger.warn(`Nothing is sent while this applies: ${st.blockedBy}.`);
  });
  t.command('off').description('Turn usage stats off and forget the install id').action(async () => {
    await setTelemetry(false);
    logger.success('Usage stats are off. Nothing is sent.');
  });
  t.command('status').description('Show whether usage stats are on, and what would stop them').action(async () => {
    const s = await telemetryStatus();
    const effective = s.enabled && !s.blockedBy;
    logger.info(`Usage stats: ${s.enabled ? 'on' : 'off'}${s.enabled && s.blockedBy ? ` (not sending: ${s.blockedBy})` : ''}`);
    logger.info(`Sending now: ${effective ? 'yes, one ping per scan' : 'no'}`);
    if (s.installId) logger.info(`Install id: ${s.installId}`);
    logger.info(`Endpoint: ${telemetryUrl()}${telemetryUrl() === TELEMETRY_URL ? '' : ' (from DEPLOYREADY_TELEMETRY_URL)'}`);
    logger.info(hint('Details: docs/TELEMETRY.md. Turn off any time: `deployready telemetry off`, DEPLOYREADY_TELEMETRY=0 or DO_NOT_TRACK=1.'));
  });
  t.command('reset').description('Create a new random install id (when on) so earlier pings cannot be linked to later ones').action(async () => {
    const s = await resetInstallId();
    logger.success(s.enabled ? `New install id: ${s.installId}` : 'Usage stats are off; the stored install id (if any) was removed.');
  });

  program.hook('postAction', async (_thisCmd, actionCmd) => {
    try {
      const o = actionCmd.opts() as { ci?: boolean; deep?: boolean; json?: boolean; offline?: boolean };
      const command = pingCommandFor(actionCmd.name(), o);
      if (!command || !last) return;
      await afterScan({ ...last, command }, { json: o.json === true, offline: o.offline === true, ci: o.ci === true });
    } catch {
      // never affects the scan
    }
  });
}
