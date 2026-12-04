/**
 * Loads/saves ~/.deployready/config.json.
 *
 * Security posture:
 * - API keys from environment variables (ANTHROPIC_API_KEY / OPENAI_API_KEY)
 *   ALWAYS take precedence and are never written to disk.
 * - The config file is written with 0600 perms (owner read/write only).
 * - Keys are never logged (logger redacts anyway).
 *
 * The on-disk file is intentionally NOT encrypted in the MVP: encryption
 * without a user-supplied passphrase only provides obfuscation and a false
 * sense of safety. File permissions + env-var preference is the honest,
 * standard CLI approach (same as npm, aws-cli, gh). Documented in README.
 */
import * as fs from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { z } from 'zod';
import type { AppConfig } from '../types';

// Resolved on every call (not at import) so HOME/USERPROFILE changes and test mocks are honoured.
const configDir = (): string => path.join(os.homedir(), '.deployready');
const configFile = (): string => path.join(configDir(), 'config.json');

/** Characters that would let a configured command be read by a shell as more than one program. */
const SHELL_META = /[;&|`$<>{}\n\r*?!"']/;
/** Backslashes and parentheses are ordinary in Windows paths (C:\\Program Files (x86)\\...); elsewhere they are shell syntax. */
const hasShellMeta = (cmd: string): boolean =>
  SHELL_META.test(cmd) || (process.platform !== 'win32' && /[()\\]/.test(cmd));

/**
 * Per-field schema for the known config fields. Each field is validated on its own so one bad value
 * only resets that field. Unknown keys are kept as they are (forward compatibility).
 */
const nullableString = z.string().nullable();
const FIELD_SCHEMAS: Record<string, z.ZodTypeAny> = {
  model: z.enum(['claude', 'openai', 'ollama', 'claude-cli', 'codex-cli']),
  claudeApiKey: nullableString,
  openaiApiKey: nullableString,
  ollamaPort: z.number().int().min(1).max(65535),
  ollamaModel: z.string().min(1),
  ollamaHost: nullableString.optional(),
  aiBaseUrl: nullableString.optional(),
  aiApiKeyEnv: nullableString.optional(),
  aiModel: nullableString.optional(),
  cliCommand: nullableString.optional(),
  cliModel: nullableString.optional(),
  codexEnabled: z.union([z.boolean(), z.enum(['true', 'false'])]).optional(),
  warnBeforeExternalSend: z.boolean(),
  allowExternalAi: z.boolean().optional(),
  defaultPorts: z.array(z.number().int().min(1).max(65535)),
  probeCommonPaths: z.boolean(),
  ownedTargets: z.array(z.string()).optional(),
  releasePolicy: z.record(z.string(), z.unknown()).optional(),
  active: z.record(z.string(), z.unknown()).optional(),
  unsafeRoutes: z.array(z.string()).optional(),
  disposableEnvironment: z.boolean().optional(),
  // Usage-stats opt-in (src/telemetry, docs/TELEMETRY.md).
  telemetry: z.object({ enabled: z.boolean().optional(), asked: z.boolean().optional(), installId: z.string().optional() }).optional(),
};

/** The stored usage-stats setting. Off by default; `asked` records that the one-time notice was shown. */
export interface TelemetrySetting {
  enabled: boolean;
  asked: boolean;
  installId?: string;
}

let warnedInvalid = false;
let warnedPerms = false;
/** Test hook: lets a test observe the once-only warnings again. */
export function resetConfigWarnings(): void {
  warnedInvalid = false;
  warnedPerms = false;
}
function warn(msg: string): void {
  process.stderr.write(`deployready: ${msg}\n`);
}

/** Ports the live scan looks for a local app on, unless the user configured their own. */
export const DEFAULT_PORTS: number[] = [3000, 5000, 8000, 8080, 4000, 5173, 3001, 4200, 4321, 8787, 8888, 5001];
/** The list `init` wrote before 0.6.1; a saved copy of it is upgraded to DEFAULT_PORTS on load. */
const LEGACY_DEFAULT_PORTS = '3000,5000,8000,8080,4000';

const DEFAULTS: AppConfig = {
  model: 'claude',
  claudeApiKey: null,
  openaiApiKey: null,
  ollamaPort: 11434,
  ollamaModel: 'llama3',
  cliCommand: null,
  cliModel: null,
  codexEnabled: true,
  warnBeforeExternalSend: true,
  defaultPorts: [...DEFAULT_PORTS],
  probeCommonPaths: false,
};

export class ConfigManager {
  static configPath(): string {
    return configFile();
  }

  /** Load config, merging file values over defaults and env vars over both. */
  static async load(): Promise<AppConfig> {
    const CONFIG_PATH = configFile();
    let fromFile: Partial<AppConfig> = {};
    let worldWritable = false;
    try {
      const raw = await fs.readFile(CONFIG_PATH, 'utf8');
      worldWritable = await ConfigManager.hardenPermissions();
      let parsed: unknown;
      try {
        parsed = JSON.parse(raw);
      } catch {
        // The parser message can quote file content (which may hold keys), so it is never shown.
        if (!warnedInvalid) warn(`${CONFIG_PATH} is not valid JSON; using defaults. Fix or delete the file.`);
        warnedInvalid = true;
        parsed = {};
      }
      fromFile = ConfigManager.validate(parsed);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
        throw new Error(
          `Could not read config at ${CONFIG_PATH}. It may be corrupt — fix or delete it. (${(err as NodeJS.ErrnoException).code ?? 'read error'})`,
        );
      }
      // No config yet — caller should run onboarding.
    }

    const merged: AppConfig = { ...DEFAULTS, ...fromFile };
    if (Array.isArray(merged.defaultPorts) && merged.defaultPorts.join(',') === LEGACY_DEFAULT_PORTS) {
      merged.defaultPorts = [...DEFAULT_PORTS];
    }

    // Only plain strings may reach the CLI providers; anything else is dropped. (Further validation
    // of the command path and model name happens where they are used.)
    if (typeof merged.cliCommand !== 'string' || !merged.cliCommand.trim()) merged.cliCommand = null;
    if (merged.cliCommand && (worldWritable || hasShellMeta(merged.cliCommand))) {
      warn(
        worldWritable
          ? 'ignoring cliCommand: the config file is writable by other users.'
          : 'ignoring cliCommand: it contains shell metacharacters; use the plain absolute path of the executable.',
      );
      merged.cliCommand = null;
    }
    if (typeof merged.cliModel !== 'string' || !merged.cliModel.trim()) merged.cliModel = null;
    merged.codexEnabled = !(merged.codexEnabled === false || (merged.codexEnabled as unknown) === 'false');

    // Environment variables win and are never persisted.
    if (process.env.ANTHROPIC_API_KEY) merged.claudeApiKey = process.env.ANTHROPIC_API_KEY;
    if (process.env.OPENAI_API_KEY) merged.openaiApiKey = process.env.OPENAI_API_KEY;

    return merged;
  }

  /**
   * Keep only values of the right type; reset invalid fields to their defaults (by omitting them) and
   * warn once with field NAMES only (never values, which may be keys).
   */
  private static validate(parsed: unknown): Partial<AppConfig> {
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      if (!warnedInvalid) warn(`${configFile()} must contain a JSON object; using defaults.`);
      warnedInvalid = true;
      return {};
    }
    const out: Record<string, unknown> = {};
    const bad: string[] = [];
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      const schema = FIELD_SCHEMAS[k];
      if (!schema) {
        out[k] = v;
      } else if (schema.safeParse(v).success) {
        out[k] = v;
      } else {
        bad.push(k);
      }
    }
    if (bad.length && !warnedInvalid) {
      warn(`ignoring invalid value(s) in ${configFile()} for: ${bad.join(', ')} (using defaults for those fields).`);
    }
    if (bad.length) warnedInvalid = true;
    return out as Partial<AppConfig>;
  }

  /**
   * POSIX: warn and chmod 0600/0700 if the file or directory is readable/writable by group or others.
   * Returns true when the file is (or was) world- or group-writable, so a command in it is not trusted.
   */
  private static async hardenPermissions(): Promise<boolean> {
    if (process.platform === 'win32') return false;
    let unsafeWrite = false;
    const fixes: Array<[string, number]> = [
      [configFile(), 0o600],
      [configDir(), 0o700],
    ];
    for (const [p, mode] of fixes) {
      try {
        const st = await fs.stat(p);
        if ((st.mode & 0o077) !== 0) {
          if (p === configFile() && (st.mode & 0o022) !== 0) unsafeWrite = true;
          if (!warnedPerms) warn(`${p} was accessible by other users; restricting it to ${mode.toString(8)}.`);
          warnedPerms = true;
          await fs.chmod(p, mode).catch(() => undefined);
        }
      } catch {
        // missing or not stat-able: nothing to harden
      }
    }
    return unsafeWrite;
  }

  /**
   * True if a config file exists on disk. A file holding nothing but the usage-stats setting does not count:
   * answering the one-time notice must not look like having run `deployready init`.
   */
  static async exists(): Promise<boolean> {
    try {
      const raw = await fs.readFile(configFile(), 'utf8');
      try {
        const keys = Object.keys(JSON.parse(raw) as Record<string, unknown>);
        if (keys.length > 0 && keys.every((k) => k === 'telemetry')) return false;
      } catch {
        // unreadable JSON: the file exists
      }
      return true;
    } catch {
      return false;
    }
  }

  /** The stored usage-stats setting; anything missing or invalid means off and not yet asked. */
  static async loadTelemetry(): Promise<TelemetrySetting> {
    const off: TelemetrySetting = { enabled: false, asked: false };
    try {
      const parsed = JSON.parse(await fs.readFile(configFile(), 'utf8')) as Record<string, unknown>;
      const r = FIELD_SCHEMAS.telemetry!.safeParse(parsed?.telemetry);
      if (!r.success || !r.data) return off;
      const t = r.data as Partial<TelemetrySetting>;
      return { enabled: t.enabled === true, asked: t.asked === true, ...(t.installId ? { installId: t.installId } : {}) };
    } catch {
      return off;
    }
  }

  /**
   * Update only the usage-stats setting. Reads and rewrites the raw file, so it never adds defaults and never
   * writes an API key that came from the environment. Returns false (and writes nothing) if the file is unreadable JSON.
   */
  static async saveTelemetry(next: TelemetrySetting): Promise<boolean> {
    let obj: Record<string, unknown> = {};
    try {
      const parsed: unknown = JSON.parse(await fs.readFile(configFile(), 'utf8'));
      if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return false;
      obj = parsed as Record<string, unknown>;
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') return false;
    }
    obj.telemetry = { enabled: next.enabled, asked: next.asked, ...(next.installId ? { installId: next.installId } : {}) };
    try {
      await fs.mkdir(configDir(), { recursive: true, mode: 0o700 });
      await fs.writeFile(configFile(), JSON.stringify(obj, null, 2), { mode: 0o600 });
      await fs.chmod(configFile(), 0o600).catch(() => undefined);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Persist config. Strips keys that came from the environment so we never
   * write an env-provided secret to disk.
   */
  static async save(config: AppConfig): Promise<void> {
    await fs.mkdir(configDir(), { recursive: true, mode: 0o700 });

    const toWrite: AppConfig = { ...config };
    if (process.env.ANTHROPIC_API_KEY && config.claudeApiKey === process.env.ANTHROPIC_API_KEY) {
      toWrite.claudeApiKey = null;
    }
    if (process.env.OPENAI_API_KEY && config.openaiApiKey === process.env.OPENAI_API_KEY) {
      toWrite.openaiApiKey = null;
    }

    const json = JSON.stringify(toWrite, null, 2);
    // Write with restrictive perms from the start (mode honored on POSIX).
    await fs.writeFile(configFile(), json, { mode: 0o600 });
    try {
      await fs.chmod(configFile(), 0o600);
    } catch {
      // chmod is a no-op / may fail on Windows; perms are enforced by NTFS ACLs.
    }
  }

  /** Resolve the active API key for the configured model, env var first. */
  static resolveKey(config: AppConfig): string | null {
    if (config.model === 'claude') return config.claudeApiKey;
    if (config.model === 'openai') return config.openaiApiKey;
    return null; // ollama needs no key
  }
}
