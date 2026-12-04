/**
 * Where the AI call goes: OpenAI-compatible base URL, the env var holding its key, the model name, the Ollama host, and the
 * opt-in snippet flag. Values come from ~/.deployready/config.json (aiBaseUrl, aiApiKeyEnv, aiModel, ollamaHost) and are
 * overridden by the environment (DEPLOYREADY_AI_BASE_URL, DEPLOYREADY_AI_API_KEY_ENV, DEPLOYREADY_AI_MODEL, OLLAMA_HOST,
 * DEPLOYREADY_AI_REVIEW_SNIPPETS), which the CLI flags set (--ai-base-url, --ai-api-key-env, --ai-model, --ollama-host,
 * --ai-review-snippets). No key value is ever read from a flag: only the NAME of an environment variable.
 */
import { isLoopbackUrl } from '../supabase/http';
import type { AppConfig } from '../types';

export const AI_ENV = {
  baseUrl: 'DEPLOYREADY_AI_BASE_URL',
  apiKeyEnv: 'DEPLOYREADY_AI_API_KEY_ENV',
  model: 'DEPLOYREADY_AI_MODEL',
  ollamaHost: 'OLLAMA_HOST',
  reviewSnippets: 'DEPLOYREADY_AI_REVIEW_SNIPPETS',
} as const;

const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

export interface AiFlagValues {
  aiBaseUrl?: string;
  aiApiKeyEnv?: string;
  aiModel?: string;
  ollamaHost?: string;
  aiReviewSnippets?: boolean;
}

/** Copies the CLI flags into the environment the router reads (in this process only; nothing is persisted). */
export function exportAiFlags(flags: AiFlagValues, env: NodeJS.ProcessEnv = process.env): void {
  if (flags.aiBaseUrl) env[AI_ENV.baseUrl] = flags.aiBaseUrl;
  if (flags.aiApiKeyEnv) env[AI_ENV.apiKeyEnv] = flags.aiApiKeyEnv;
  if (flags.aiModel) env[AI_ENV.model] = flags.aiModel;
  if (flags.ollamaHost) env[AI_ENV.ollamaHost] = flags.ollamaHost;
  if (flags.aiReviewSnippets) env[AI_ENV.reviewSnippets] = '1';
}

export function reviewSnippetsEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return /^(1|true|yes)$/i.test(env[AI_ENV.reviewSnippets] ?? '');
}

/** Config with the environment overrides applied. A base URL means "OpenAI-compatible chat completions", so it selects the openai provider. */
export function applyAiOverrides(config: AppConfig, env: NodeJS.ProcessEnv = process.env): AppConfig {
  const out: AppConfig = { ...config };
  const base = env[AI_ENV.baseUrl]?.trim();
  if (base) out.aiBaseUrl = base;
  if (out.aiBaseUrl) out.model = 'openai'; // a base URL (flag, env or config) means an OpenAI-compatible endpoint
  const keyEnv = env[AI_ENV.apiKeyEnv]?.trim();
  if (keyEnv) out.aiApiKeyEnv = keyEnv;
  const model = env[AI_ENV.model]?.trim();
  if (model) out.aiModel = model;
  const host = env[AI_ENV.ollamaHost]?.trim();
  if (host) out.ollamaHost = host;
  return out;
}

/** The API key for the OpenAI-compatible provider: the env var named by aiApiKeyEnv, else the usual openaiApiKey. Never from a flag. */
export function resolveOpenAiKey(config: AppConfig, env: NodeJS.ProcessEnv = process.env): string | null {
  if (config.aiApiKeyEnv) {
    if (!ENV_NAME_RE.test(config.aiApiKeyEnv)) return null;
    return env[config.aiApiKeyEnv]?.trim() || null;
  }
  return config.openaiApiKey;
}

/** `<base>/chat/completions` for an OpenAI-compatible base URL (https, or http on loopback only). Throws on anything else. */
export function chatCompletionsUrl(baseUrl: string): string {
  let u: URL;
  try {
    u = new URL(baseUrl);
  } catch {
    throw new Error('The AI base URL is not a valid URL (expected something like https://host/v1).');
  }
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLoopbackUrl(baseUrl))) {
    throw new Error('The AI base URL must use https:// (plain http is only allowed for a local, loopback server).');
  }
  if (u.username || u.password) throw new Error('The AI base URL must not contain credentials; put the key in an environment variable and name it with --ai-api-key-env.');
  u.search = '';
  u.hash = '';
  return `${u.toString().replace(/\/+$/, '')}/chat/completions`;
}

/** Ollama accepts `host`, `host:port`, `http://host:port` (its own OLLAMA_HOST format). Returns the origin to call. */
export function ollamaOrigin(host: string | null | undefined, port: number): string {
  const raw = (host ?? '').trim();
  if (!raw) return `http://127.0.0.1:${port}`;
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `http://${raw}`;
  const u = new URL(withScheme);
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('The Ollama host must be http:// or https://.');
  if (u.username || u.password) throw new Error('The Ollama host must not contain credentials.');
  // 0.0.0.0 is a bind address, not a place to connect to.
  const hostname = u.hostname === '0.0.0.0' ? '127.0.0.1' : u.hostname;
  const hasPort = /^[a-z][a-z0-9+.-]*:\/\/[^/]*:\d+/i.test(withScheme);
  const portPart = u.port || (hasPort ? '' : u.protocol === 'https:' ? '' : String(port));
  return `${u.protocol}//${hostname.includes(':') && !hostname.startsWith('[') ? `[${hostname}]` : hostname}${portPart ? `:${portPart}` : ''}`;
}

export function isLoopbackHost(origin: string): boolean {
  return isLoopbackUrl(origin);
}

export function hostLabel(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return 'the configured AI endpoint';
  }
}
