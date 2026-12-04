/**
 * Names the KIND of a secret (never its value): `openai_key`, `cloud_client_secret`, `smtp_password`,
 * `mongodb_uri`, `jwt_secret`, `stripe_key`, ... Used for committed env files and the git-history scan,
 * so a finding can say what leaked without ever printing it.
 */
import { detectionConfidence, isHighEntropyToken, scanLine, type SecretSpan } from './scan';

const DETECTOR_TYPE: Record<string, string> = {
  'anthropic-api-key': 'anthropic_key',
  'openai-api-key': 'openai_key',
  'github-token': 'github_token',
  'github-fine-grained-pat': 'github_token',
  'gitlab-token': 'gitlab_token',
  'aws-access-key-id': 'aws_access_key',
  'aws-secret-access-key': 'aws_secret_key',
  'google-api-key': 'google_api_key',
  'google-oauth-client-secret': 'cloud_client_secret',
  'azure-ad-client-secret': 'cloud_client_secret',
  'gcp-service-account-key-id': 'gcp_service_account',
  'azure-storage-key': 'azure_storage_key',
  'azure-shared-access-key': 'azure_shared_access_key',
  'azure-sas-signature': 'azure_sas_signature',
  'stripe-secret-key': 'stripe_key',
  'stripe-webhook-secret': 'stripe_webhook_secret',
  'slack-token': 'slack_token',
  'slack-app-token': 'slack_token',
  'slack-webhook': 'slack_webhook',
  'sendgrid-api-key': 'sendgrid_key',
  'npm-token': 'npm_token',
  'supabase-secret-key': 'supabase_secret_key',
  'supabase-service-role-jwt': 'supabase_service_role_key',
  jwt: 'jwt_token',
  'private-key': 'private_key',
  'putty-private-key': 'private_key',
  'bearer-token': 'bearer_token',
  'basic-auth-header': 'basic_auth',
};

/** Type of a connection string from its scheme. */
export function connectionStringType(line: string): string {
  const scheme = /\b([a-z][a-z0-9+.-]{1,30}):\/\/[^\s:@/'"`<>]{0,200}:[^\s@/'"`<>]{1,200}@/i.exec(line)?.[1]?.toLowerCase() ?? '';
  if (scheme.startsWith('mongodb')) return 'mongodb_uri';
  if (scheme.startsWith('postgres') || scheme === 'cockroachdb') return 'postgres_uri';
  if (scheme.startsWith('mysql') || scheme === 'mariadb') return 'mysql_uri';
  if (scheme.startsWith('redis')) return 'redis_uri';
  if (scheme.startsWith('amqp')) return 'amqp_uri';
  return 'connection_string';
}

/** Secret type implied by the NAME of a variable that holds a real-looking value. */
export function typeFromKeyName(key: string): string | null {
  const k = key.toUpperCase();
  if (/CLIENT_?SECRET/.test(k)) return 'cloud_client_secret';
  if (/(?:SMTP|MAIL|EMAIL)\w*(?:PASS|PWD)/.test(k) || /(?:PASS|PWD)\w*(?:SMTP|MAIL)/.test(k)) return 'smtp_password';
  if (/OPENAI\w*(?:KEY|TOKEN|SECRET)/.test(k)) return 'openai_key';
  if (/ANTHROPIC\w*(?:KEY|TOKEN)/.test(k)) return 'anthropic_key';
  if (/STRIPE\w*(?:SECRET|WEBHOOK)|STRIPE_?(?:SK|KEY)$/.test(k)) return 'stripe_key';
  if (/(?:JWT|JWS|JWE)\w*(?:SECRET|KEY)|(?:SESSION|COOKIE|NEXTAUTH|AUTH)\w*SECRET|(?:^|_)SECRET_?KEY(?:_BASE)?$|SIGNING_?(?:SECRET|KEY)/.test(k)) return 'jwt_secret';
  if (/(?:DB|DATABASE|POSTGRES|MYSQL|MONGO|REDIS)\w*(?:PASS|PWD)/.test(k)) return 'database_password';
  if (/SERVICE_?ROLE/.test(k)) return 'supabase_service_role_key';
  if (/AWS\w*SECRET/.test(k)) return 'aws_secret_key';
  if (/PRIVATE_?KEY/.test(k)) return 'private_key';
  if (/(?:PASS(?:WORD|WD)?|PWD)$/.test(k)) return 'password';
  if (/(?:SECRET)$/.test(k)) return 'secret';
  if (/(?:TOKEN)$/.test(k)) return 'api_token';
  if (/(?:API_?KEY|APIKEY|ACCESS_?KEY)$/.test(k)) return 'api_key';
  return null;
}

/** Type for a detected span (shape, URL credentials, or a secret-named assignment). */
export function typeOfSpan(s: SecretSpan, line = ''): string {
  if (s.kind === 'url-credentials') return connectionStringType(line);
  const byShape = DETECTOR_TYPE[s.id];
  if (byShape) return byShape;
  if (s.kind === 'kv' && s.key) return typeFromKeyName(s.key) ?? 'secret';
  return s.id.replace(/-/g, '_');
}

const PLACEHOLDER_RE = /^(?:|change[-_ ]?(?:me|this|it)\b.*|your[-_ ].*|<.*>|x{3,}|\*{3,}|\.{3,}|todo|tbd|none|null|undefined|example.*|placeholder.*|replace[-_ ].*|insert[-_ ].*|secret|password|test|dummy|fake|sample|\$\{?[A-Za-z_][A-Za-z0-9_]*\}?)$/i;
const PUBLIC_PREFIX_RE = /^(?:VITE|NEXT_PUBLIC|PUBLIC|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|GATSBY|STORYBOOK)_/;
const HARMLESS_RE = /^(?:\d+|true|false|yes|no|on|off|local|dev|development|prod|production|staging|test|testing|debug|info|warn|warning|error|localhost(?::\d+)?|127\.0\.0\.1(?::\d+)?)$/i;

/** Is this env entry something that ships to the browser or is a harmless setting (so it never names a secret type)? */
export function isPublicOrHarmless(key: string, value: string): boolean {
  if (PLACEHOLDER_RE.test(value) || /example|dummy|fake|change[-_ ]?me|your[-_]/i.test(value)) return true;
  if (HARMLESS_RE.test(value) || /\s/.test(value)) return true;
  if (/^(?:sk_|rk_|sb_secret_|gh[pousr]_|AKIA)/.test(value)) return false;
  if (/^pk_(?:live|test)_/.test(value)) return true;
  if (PUBLIC_PREFIX_RE.test(key) || /PUBLISHABLE|ANON_?KEY/i.test(key)) return !/SERVICE_?ROLE|SECRET|PRIVATE/i.test(key);
  return false;
}

/**
 * A PEM private key with a real body: header, footer and at least 100 base64 characters between them. Handles real newlines and the
 * JSON / dotenv-escaped `\\n` form (`FIREBASE_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----\\nMII...\\n-----END PRIVATE KEY-----\\n"`).
 */
export function hasPemPrivateKey(text: string): boolean {
  for (const m of text.matchAll(/-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----([\s\S]{100,8000}?)-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/g)) {
    const body = m[1]!.replace(/\\[nrt]/g, '').replace(/\s+/g, '');
    if (/^[A-Za-z0-9+/=]{100,}$/.test(body) && !/^(.)\1+$/.test(body)) return true;
  }
  return false;
}

/**
 * Secret types present in the text of a .env-style file, sorted and de-duplicated. Publishable keys
 * (`NEXT_PUBLIC_*`, anon, `pk_`), placeholders and plain settings are skipped.
 */
export function classifyEnvSecrets(text: string): string[] {
  const types = new Set<string>();
  if (hasPemPrivateKey(text)) types.add('private_key');
  if (/"client_email"\s*:/.test(text) && /"private_key"\s*:\s*"-----BEGIN/.test(text)) types.add('gcp_service_account');
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*(.*)$/.exec(line);
    if (!m) continue;
    const key = m[1]!;
    let value = m[2]!.trim();
    const q = /^(["'])(.*)\1/.exec(value);
    value = q ? q[2]! : value.replace(/\s+#.*$/, '').trim();
    if (isPublicOrHarmless(key, value)) continue;
    const spans = scanLine(`${key}=${value}`).filter((s) => s.secret && detectionConfidence(s) === 'high');
    if (spans.length > 0) {
      for (const s of spans) types.add(typeOfSpan(s, value));
      continue;
    }
    const byKey = typeFromKeyName(key);
    if (byKey && value.length >= 6 && !/^https?:\/\/[^@\s]*$/.test(value) && (!/^[\w./\\:-]{1,60}$/.test(value) || /[\d]/.test(value) || value.length >= 12)) {
      types.add(byKey);
    }
  }
  return [...types].sort();
}

/** A secret span worth reporting from history: shape / URL credentials at high confidence, or a secret-named high-entropy literal. */
export function historySpanType(s: SecretSpan, line: string): string | null {
  if (!s.secret) return null;
  const conf = detectionConfidence(s);
  if (!conf) return null;
  if (conf === 'high') return typeOfSpan(s, line);
  if (s.kind === 'kv' && s.quoted !== false && isHighEntropyToken(s.value) && /[A-Za-z]/.test(s.value) && /\d/.test(s.value)) return typeOfSpan(s, line);
  return null;
}
