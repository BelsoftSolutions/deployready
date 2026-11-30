/**
 * The ONLY data a usage ping may contain. The key list below is the contract documented in docs/TELEMETRY.md;
 * tests/w7-telemetry.test.ts fails if a key is added here without being added to the document.
 */
import type { ScanReport } from '../types';

export const PING_COMMANDS = ['quick', 'analyze', 'deep', 'ci', 'mcp', 'diff', 'hook'] as const;
export type PingCommand = (typeof PING_COMMANDS)[number];

/** Top-level payload keys, in documentation order. */
export const PAYLOAD_KEYS = ['v', 'installId', 'version', 'os', 'nodeMajor', 'command', 'counts', 'releaseState', 'durationMs', 'day'] as const;
/** Keys of `counts`. */
export const COUNT_KEYS = ['critical', 'warning', 'info'] as const;

export interface PingPayload {
  v: 1;
  installId: string;
  version: string;
  os: string;
  nodeMajor: number;
  command: PingCommand;
  counts: { critical: number; warning: number; info: number };
  releaseState: string;
  durationMs: number;
  day: string;
}

export function buildPayload(input: {
  installId: string;
  version: string;
  command: PingCommand;
  report: Pick<ScanReport, 'summary' | 'release'>;
  durationMs: number;
  now?: Date;
}): PingPayload {
  const n = (x: unknown): number => (typeof x === 'number' && Number.isFinite(x) && x >= 0 ? Math.floor(x) : 0);
  return {
    v: 1,
    installId: input.installId,
    version: input.version,
    os: process.platform,
    nodeMajor: Number.parseInt((process.versions.node.split('.')[0] ?? '0'), 10) || 0,
    command: input.command,
    counts: { critical: n(input.report.summary?.critical), warning: n(input.report.summary?.warning), info: n(input.report.summary?.info) },
    releaseState: input.report.release?.state ?? 'unknown',
    durationMs: n(input.durationMs),
    day: (input.now ?? new Date()).toISOString().slice(0, 10),
  };
}
