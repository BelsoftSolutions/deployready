/**
 * Shared-secret authentication in an Edge Function / handler: the request's token (a header, a bearer value, a query value) is compared
 * with a secret that lives in an environment variable (`CRON_SECRET`, a webhook token, an internal API key). That is an auth check
 * even though no user session is involved.
 */

const SECRET_ENV_RE = /secret|token|api_?key|passphrase|password|cron|webhook|internal|service_?role|admin_?key|auth_?key|shared/i;
const NOT_A_SECRET_ENV_RE = /^(?:SUPABASE_URL|SUPABASE_ANON_KEY|ANON_KEY|PUBLIC_\w+|NEXT_PUBLIC_\w+|VITE_\w+)$/;

/** Variable names that hold a secret read from the environment: `const cron = Deno.env.get('CRON_SECRET')`. */
function secretVars(source: string): string[] {
  const out: string[] = [];
  for (const m of source.matchAll(/\b(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:Deno\.env\.get|process\.env\.|process\.env\[|Bun\.env\.|env\.|c\.env\.)\s*\(?\s*['"]?(\w+)/g)) {
    if (SECRET_ENV_RE.test(m[2]!) && !NOT_A_SECRET_ENV_RE.test(m[2]!)) out.push(m[1]!);
  }
  return out;
}

const ENV_READ = String.raw`(?:Deno\.env\.get\s*\(\s*['"](\w*)['"]\s*\)|process\.env\.(\w+)|Bun\.env\.(\w+))`;

export function comparesSecretEnv(source: string): boolean {
  // `if (token !== Deno.env.get('CRON_SECRET'))`, `authHeader === \`Bearer ${Deno.env.get('X_SECRET')}\``, `secret !== process.env.WEBHOOK_TOKEN`
  const direct = new RegExp(`(?:[!=]==?\\s*(?:\`Bearer\\s*\\\${\\s*)?${ENV_READ}|${ENV_READ}\\s*[!=]==?)`, 'g');
  for (const m of source.matchAll(direct)) {
    const env = m.slice(1).find((x) => x);
    if (env && SECRET_ENV_RE.test(env) && !NOT_A_SECRET_ENV_RE.test(env)) return true;
  }
  for (const v of secretVars(source)) {
    const name = v.replace(/\$/g, '\\$');
    // `token !== cronSecret`, `cronSecret !== token`, `timingSafeEqual(a, cronSecret)`, `[a, b].includes(cronSecret)`
    if (new RegExp(`[!=]==?\\s*(?:\`Bearer\\s*\\\${\\s*)?${name}\\b|\\b${name}\\s*[!=]==?\\s*(?!(?:undefined|null|true|false|NaN)\\b|["'\`]{2})[\\w.]|\\b(?:equals|compare|safeEqual|timingSafeEqual)\\w*\\s*\\([^)]*\\b${name}\\b`).test(source)) return true;
  }
  return false;
}
