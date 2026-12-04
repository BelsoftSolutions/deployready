/**
 * Credentials that are public by design: they are shipped to every browser or app user and protected by an allowlist or
 * by the provider's own rules, not by secrecy. Seeing one in git history is not a leak that needs rotation.
 *  - Firebase web `apiKey` / `google-services.json` keys and Google Maps / Places browser keys
 *  - Shopify Storefront API tokens, Stripe publishable keys (`pk_`), Mapbox public tokens (`pk.`)
 *  - Supabase anon / publishable keys (a JWT whose role is `anon`, or `sb_publishable_`)
 *  - analytics / monitoring ids (GA, GTM, PostHog `phc_`, Mixpanel, Segment, Sentry DSN, Hotjar, Clarity, pixel ids)
 * Never matches provider secrets (`sk_`, service-role, `sb_secret_`) and never a Gemini / generative-AI key by name.
 */
const FIREBASE_CTX_RE = /firebase|google-?services|GoogleService-Info|authDomain|messagingSenderId|storageBucket|current_key|NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|maps\.googleapis\.com\/maps\/api\/js|google_?maps|gmaps|places_?api|maps_?(?:api_?)?key|browser_?key/i;
const AI_KEY_CTX_RE = /gemini|generative|palm|vertex|openai|anthropic|bard|secret|private|server/i;
const STOREFRONT_CTX_RE = /storefront/i;
const ANALYTICS_CTX_RE = /analytics|gtm|gtag|pixel|posthog|mixpanel|sentry|dsn|segment|amplitude|hotjar|clarity|measurement|heap|plausible|fullstory|logrocket|publishable|public_?(?:key|token)|search_?only|algolia.*search|recaptcha.*site|site_?key/i;
const SECRET_SHAPE_RE = /^(?:sk_|rk_|sb_secret_|gh[pousr]_|AKIA|xox[bap]-|shp(?:at|ss|ca|pa)_)/;

function jwtRole(v: string): string | null {
  const m = /^eyJ[\w-]+\.([\w-]+)\.[\w-]+$/.exec(v);
  if (!m) return null;
  try {
    const j = JSON.parse(Buffer.from(m[1]!.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')) as { role?: unknown };
    return typeof j.role === 'string' ? j.role : null;
  } catch {
    return null;
  }
}

/** `value` was found on `line` of `file` (key = the variable / property name when known). */
export function isPublicByDesignKey(file: string, line: string, value: string, key = ''): boolean {
  if (SECRET_SHAPE_RE.test(value) || /service[_-]?role|SECRET|PRIVATE/i.test(key)) return false;
  if (/^pk_(?:live|test)_/.test(value) || /^sb_publishable_/.test(value) || /^pk\.eyJ/.test(value)) return true;
  if (/^phc_[A-Za-z0-9]{20,}$/.test(value) || /^(?:G|GTM|UA|AW)-[A-Z0-9-]{4,}$/.test(value)) return true;
  if (/^https:\/\/[0-9a-f]{16,}@[\w.-]*sentry\.io\//i.test(value)) return true;
  const role = jwtRole(value);
  if (role === 'anon') return true;
  if (role === 'service_role') return false;
  const ctx = `${file} ${key} ${line}`;
  if (/^AIza[\w-]{30,}$/.test(value)) return FIREBASE_CTX_RE.test(ctx) && !AI_KEY_CTX_RE.test(`${key} ${line.replace(/firebase/gi, '')}`);
  if (STOREFRONT_CTX_RE.test(ctx)) return true;
  if (/^eyJ/.test(value) && /anon|publishable/i.test(ctx)) return true;
  return key !== '' && ANALYTICS_CTX_RE.test(key) && !/secret|private|service/i.test(key);
}
