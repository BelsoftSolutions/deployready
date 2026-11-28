/**
 * Safe child-process runner for engines: execFile with an argument array (never a
 * shell), a timeout, an output cap, a cwd that must be the project root, and a
 * minimal environment (no tokens or API keys are passed through).
 */
import { execFile } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';

export const MAX_OUTPUT_BYTES = 20 * 1024 * 1024;
export const DEFAULT_TIMEOUT_MS = 120_000;

/** Variables an engine may need to reach a registry through a proxy. Nothing else is inherited. */
const PASSTHROUGH = [
  'PATH', 'PATHEXT', 'COMSPEC', 'ComSpec', 'HOME', 'USERPROFILE', 'TMPDIR', 'TEMP', 'TMP', 'LANG', 'LC_ALL', 'SYSTEMROOT',
  'HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'no_proxy',
  'NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE',
];

export function minimalEnv(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const k of PASSTHROUGH) if (process.env[k] !== undefined) env[k] = process.env[k];
  env.CI = '1';
  env.NO_COLOR = '1';
  return { ...env, ...extra };
}

export interface ExecResult {
  stdout: string;
  stderr: string;
  /** Exit code; null when killed (timeout) or the process could not start. */
  code: number | null;
  timedOut: boolean;
  /** Output exceeded the cap and the process was killed. */
  truncated: boolean;
  /** Spawn failure message (e.g. ENOENT). */
  spawnError?: string;
}

export interface ExecOptions {
  cwd: string;
  timeoutMs?: number;
  env?: Record<string, string>;
}

export function runBinary(bin: string, args: string[], opts: ExecOptions): Promise<ExecResult> {
  return new Promise((resolve) => {
    let cwd: string;
    try {
      cwd = fs.realpathSync(opts.cwd);
    } catch {
      resolve({ stdout: '', stderr: '', code: null, timedOut: false, truncated: false, spawnError: 'cwd does not exist' });
      return;
    }
    let file = bin;
    let argv = args;
    let verbatim = false;
    if (process.platform === 'win32' && /\.(cmd|bat)$/i.test(bin)) {
      const inv = windowsShimInvocation(bin, args);
      if ('error' in inv) {
        resolve({ stdout: '', stderr: '', code: null, timedOut: false, truncated: false, spawnError: inv.error });
        return;
      }
      file = inv.file;
      argv = inv.args;
      verbatim = true;
    }
    execFile(
      file,
      argv,
      { cwd, timeout: opts.timeoutMs ?? DEFAULT_TIMEOUT_MS, maxBuffer: MAX_OUTPUT_BYTES, env: minimalEnv(opts.env), shell: false, windowsHide: true, windowsVerbatimArguments: verbatim, encoding: 'utf8' },
      (err, stdout, stderr) => {
        const e = err as (NodeJS.ErrnoException & { killed?: boolean; signal?: string; code?: unknown }) | null;
        if (!e) return resolve({ stdout, stderr, code: 0, timedOut: false, truncated: false });
        const truncated = e.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER';
        const timedOut = Boolean(e.killed) && !truncated && e.signal === 'SIGTERM';
        if (typeof e.code === 'number') return resolve({ stdout, stderr, code: e.code, timedOut: false, truncated: false });
        resolve({ stdout: String(stdout ?? ''), stderr: String(stderr ?? ''), code: null, timedOut, truncated, spawnError: truncated || timedOut ? undefined : e.message });
      },
    );
  });
}

/** Find an executable on PATH without invoking a shell. On Windows, PATHEXT extensions (.exe, .cmd, …) are tried. */
export function findOnPath(name: string, platform: NodeJS.Platform = process.platform): string | undefined {
  const exts = platform === 'win32'
    ? ['', ...(process.env.PATHEXT ?? '.COM;.EXE;.BAT;.CMD').split(';').filter(Boolean).map((e) => e.toLowerCase())]
    : [''];
  for (const dir of (process.env.PATH ?? '').split(path.delimiter)) {
    if (!dir) continue;
    for (const ext of exts) {
      const p = path.join(dir, name + ext);
      try {
        fs.accessSync(p, platform === 'win32' ? fs.constants.F_OK : fs.constants.X_OK);
        if (fs.statSync(p).isFile()) return p;
      } catch {
        /* next */
      }
    }
  }
  return undefined;
}

/** Arguments allowed through cmd.exe for .cmd/.bat shims: no quotes, spaces or shell metacharacters. */
// `~` is allowed: it is not special to cmd.exe and appears in Windows 8.3 short paths (C:\Users\RUNNER~1\…).
const SAFE_CMD_ARG = /^[A-Za-z0-9._\-=:/\\@+,~]*$/;

/**
 * Windows cannot execFile a .cmd/.bat shim (e.g. npm.cmd, pnpm.cmd) without cmd.exe. DeployReady only
 * passes its own constant arguments to such shims, so they are validated strictly and anything that could
 * be interpreted by cmd.exe is refused rather than escaped.
 */
export function windowsShimInvocation(bin: string, args: string[]): { file: string; args: string[] } | { error: string } {
  const bad = args.find((a) => !SAFE_CMD_ARG.test(a));
  if (bad !== undefined || /["%^&|<>]/.test(bin)) return { error: 'refusing to pass this argument through cmd.exe to a .cmd/.bat shim' };
  return { file: process.env.ComSpec || 'cmd.exe', args: ['/d', '/s', '/c', `""${bin}" ${args.join(' ')}"`] };
}

/** Parse untrusted JSON; undefined when it is not valid JSON. */
export function parseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

export const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
export const str = (v: unknown): string | undefined => (typeof v === 'string' && v.length > 0 ? v.slice(0, 2000) : undefined);

/** Standard failure text for a non-successful ExecResult; undefined when the run itself was fine. */
export function execFailure(r: ExecResult, label: string): string | undefined {
  if (r.spawnError) return `${label}: could not start (${r.spawnError})`;
  if (r.timedOut) return `${label}: timed out`;
  if (r.truncated) return `${label}: output exceeded ${MAX_OUTPUT_BYTES} bytes and was discarded`;
  return undefined;
}
