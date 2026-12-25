/**
 * Opt-in, anonymous usage ping (docs/TELEMETRY.md, docs/PRIVACY.md). Off by default.
 * Nothing here reads code, paths or finding text; the payload is built from numbers and fixed words only.
 */
import * as crypto from 'crypto';
import * as http from 'http';
import * as https from 'https';
import { ConfigManager, type TelemetrySetting } from '../config/ConfigManager';
import { getVersion } from '../utils/version';
import { buildPayload, type PingCommand, type PingPayload } from './payload';
import type { ScanReport } from '../types';
import { hint } from '../utils/selfCommand';

/** Placeholder until the maintainer provides the real receiver. */
export const TELEMETRY_URL = 'https://telemetry.deployready.dev/v1/ping';
export const PING_TIMEOUT_MS = 2000;

export const ASK_LINE =
  hint('Help improve DeployReady with anonymous usage stats? `deployready telemetry on` (details: docs/TELEMETRY.md). This is asked once.');

export function telemetryUrl(env: NodeJS.ProcessEnv = process.env): string {
  return env.DEPLOYREADY_TELEMETRY_URL?.trim() || TELEMETRY_URL;
}

export interface GateContext {
  env?: NodeJS.ProcessEnv;
  json?: boolean;
  offline?: boolean;
  ci?: boolean;
  mcp?: boolean;
  /** Whether stdout is an interactive terminal. */
  tty?: boolean;
}

const isTruthy = (v: string | undefined): boolean => v !== undefined && v.trim() !== '' && !/^(0|false|no|off)$/i.test(v.trim());

/**
 * Why usage stats must not be asked about or sent right now, or null. These conditions win over a stored `on`.
 * The list is documented in docs/TELEMETRY.md.
 */
export function disabledReason(c: GateContext = {}): string | null {
  const env = c.env ?? process.env;
  if (isTruthy(env.DO_NOT_TRACK)) return 'DO_NOT_TRACK is set';
  const own = env.DEPLOYREADY_TELEMETRY;
  if (own !== undefined && /^(0|false|off|no)$/i.test(own.trim())) return 'DEPLOYREADY_TELEMETRY=0';
  if (c.ci || isTruthy(env.CI)) return 'running in CI';
  if (c.json) return '--json output';
  if (c.mcp) return 'MCP mode';
  if (c.offline) return '--offline';
  if (c.tty === false) return 'stdout is not a terminal';
  return null;
}

export interface TelemetryStatus extends TelemetrySetting {
  /** Set when an override currently disables pings whatever the stored setting says. */
  blockedBy: string | null;
}

export async function telemetryStatus(ctx: GateContext = {}): Promise<TelemetryStatus> {
  const s = await ConfigManager.loadTelemetry();
  return { ...s, blockedBy: disabledReason({ ...ctx, tty: ctx.tty ?? Boolean(process.stdout.isTTY) }) };
}

export async function setTelemetry(on: boolean): Promise<TelemetrySetting> {
  const prev = await ConfigManager.loadTelemetry();
  const next: TelemetrySetting = on
    ? { enabled: true, asked: true, installId: prev.installId ?? crypto.randomUUID() }
    : { enabled: false, asked: true };
  await ConfigManager.saveTelemetry(next);
  return next;
}

/** A fresh random id (only when usage stats are on; otherwise the stored id is just dropped). */
export async function resetInstallId(): Promise<TelemetrySetting> {
  const prev = await ConfigManager.loadTelemetry();
  const next: TelemetrySetting = prev.enabled ? { ...prev, installId: crypto.randomUUID() } : { enabled: false, asked: prev.asked };
  await ConfigManager.saveTelemetry(next);
  return next;
}

/** One POST, 2 s cap, never rejects, never retried. Resolves true when the request was written. */
export function postPing(url: string, payload: PingPayload, timeoutMs = PING_TIMEOUT_MS): Promise<boolean> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (ok: boolean): void => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve(ok);
    };
    const timer = setTimeout(() => {
      req?.destroy();
      finish(false);
    }, timeoutMs);
    timer.unref?.();
    let req: http.ClientRequest | undefined;
    try {
      const u = new URL(url);
      const loopback = u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '[::1]';
      // https only; plain http is accepted for a loopback receiver (tests, local development).
      if (u.protocol !== 'https:' && !(u.protocol === 'http:' && loopback)) return finish(false);
      const body = JSON.stringify(payload);
      const mod = u.protocol === 'https:' ? https : http;
      req = mod.request(
        u,
        {
          method: 'POST',
          agent: false,
          timeout: timeoutMs,
          headers: { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body), 'user-agent': `deployready/${getVersion()}` },
        },
        (res) => {
          res.resume();
          res.on('end', () => finish(true));
          res.on('error', () => finish(false));
        },
      );
      req.on('timeout', () => {
        req?.destroy();
        finish(false);
      });
      req.on('error', () => finish(false));
      req.end(body);
    } catch {
      finish(false);
    }
  });
}

export interface ScanInfo {
  command: PingCommand;
  report: Pick<ScanReport, 'summary' | 'release'>;
  durationMs: number;
}

/**
 * Called once after a scan. Sends the ping when usage stats are on, or (first interactive run only) prints the
 * one-line notice. Never throws.
 */
export async function afterScan(scan: ScanInfo, ctx: GateContext = {}, out: (line: string) => void = (l) => console.log(l)): Promise<'sent' | 'failed' | 'asked' | 'skipped'> {
  try {
    const gate = { ...ctx, tty: ctx.tty ?? Boolean(process.stdout.isTTY) };
    if (disabledReason(gate)) return 'skipped';
    const s = await ConfigManager.loadTelemetry();
    if (s.enabled && s.installId) {
      const payload = buildPayload({ installId: s.installId, version: getVersion(), command: scan.command, report: scan.report, durationMs: scan.durationMs });
      return (await postPing(telemetryUrl(gate.env), payload)) ? 'sent' : 'failed';
    }
    if (!s.enabled && !s.asked) {
      out(ASK_LINE);
      await ConfigManager.saveTelemetry({ enabled: false, asked: true });
      return 'asked';
    }
  } catch {
    // usage stats must never affect a scan
  }
  return 'skipped';
}
