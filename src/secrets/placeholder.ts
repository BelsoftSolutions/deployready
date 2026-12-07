/**
 * Placeholder / non-literal value classification, shared by detection and redaction.
 *
 * Rule: a value is a placeholder only when the WHOLE value is a clear placeholder
 * (`changeme`, `your-key-here`, `<token>`, `xxxx`, `${VAR}`, `process.env.X`, empty, …).
 * A value that merely STARTS with test/demo/example/sample (`test-Xy9!real…`) is a
 * real-looking value and is treated as a secret.
 */

const WHOLE_PLACEHOLDER_RE = new RegExp(
  '^(?:' +
    [
      'change[-_ ]?me(?:[-_ ]?(?:please|now|later))?',
      'change[-_ ]?this',
      'placeholder',
      'example',
      'sample',
      'test',
      'testing',
      'demo',
      'dummy',
      'fake',
      'secret',
      'password',
      'passwd',
      'pass',
      'pwd',
      'token',
      'apikey',
      'api[-_ ]?key',
      'key',
      'value',
      'todo',
      'tbd',
      'fixme',
      'none',
      'null',
      'nil',
      'undefined',
      'empty',
      'redacted',
      'hidden',
      'secret[-_ ]?here',
      'insert[-_ ][\\w -]{0,40}',
      'enter[-_ ][\\w -]{0,40}',
      'replace[-_ ][\\w -]{0,40}',
      'your[-_ .]?[\\w .-]{0,60}',
      'my[-_ ]?(?:secret|password|token|api[-_ ]?key|key)(?:[-_ ]?here)?',
      '[\\w-]{0,30}[-_ ]here',
      'x{3,}',
      '\\*{3,}',
      '•{3,}',
      '\\.{3,}',
      '…',
      '-+',
      '_+',
      '0+',
    ].join('|') +
    ')$',
  'i',
);

/** Template / env-reference shapes that are not literal values. */
const REFERENCE_RE =
  /^(?:\$\{[^}]{0,200}\}|\$\{\{[^}]{0,200}\}\}|\{\{[^}]{0,200}\}\}|\$[A-Za-z_][A-Za-z0-9_]*|%\(?[A-Za-z_][A-Za-z0-9_]*\)?s?%?|<[^<>]{0,100}>|\[[A-Z_ ]{2,60}\]|(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|getenv|env)\b[\w.[\]('"]*\)?|\$\(\s*[\w ./-]{1,100}\))$/;

/** True when the whole value is a clear placeholder or an env/template reference, not a literal secret. */
export function isPlaceholder(raw: string): boolean {
  const v = (raw ?? '').trim();
  if (v === '') return true;
  if (v.includes('«REDACTED')) return true;
  if (WHOLE_PLACEHOLDER_RE.test(v)) return true;
  if (REFERENCE_RE.test(v)) return true;
  // Mostly masking characters: "sk-xxxxxxxxxxxx", "AKIA************", "ghp_XXXXXXXX".
  const masked = (v.match(/[xX*•]/g) ?? []).length;
  if (v.length >= 6 && masked / v.length >= 0.6) return true;
  // "sk-...", "eyJ...": a short prefix followed by an ellipsis.
  if (v.length <= 24 && /(?:\.{3}|…)$/.test(v)) return true;
  return false;
}

/** Shannon entropy in bits per character. */
export function entropy(s: string): number {
  if (!s) return 0;
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/**
 * Secret-NAMED keys (variable, property, header, env, YAML/TOML/JSON keys).
 * `auth` alone, `key` alone and `author`-like names are deliberately not secret names.
 */
const SECRET_KEY_RE =
  /(?:secret|passw(?:or)?d|passwd|passphrase|(?:^|[^a-z])pwd(?:$|[^a-z])|(?:^|[_.-])pass(?:$|[_.-])|api[_-]?key|apikey|access[_-]?key|private[_-]?key|signing[_-]?key|encryption[_-]?key|master[_-]?key|session[_-]?key|auth[_-]?key|client[_-]?secret|credential|token|authorization|(?:^|[_.-])auth$|cookie|conn(?:ection)?[_-]?str(?:ing)?|(?:database|db|redis|mongo(?:db)?|amqp|rabbitmq)[_-]?(?:url|uri|dsn)|^dsn$)/i;

/** Names that contain a secret word but describe metadata about it, not the secret itself. */
const NON_SECRET_KEY_RE =
  /(?:^|[_.-])(?:url|uri|endpoint|type|name|field|label|length|len|count|limit|max|min|ttl|path|file|filename|header|prefix|hint|policy|rules?|regex|pattern|schema|placeholder|expires?(?:_?in|_?at)?|expiry|lifetime|duration|timeout|storage|mode|strategy|provider|format|algorithm|alg|version|enabled|required|visible|input|location|source|kind)$|^(?:max|num|n|total|input|output|prompt|completion)_?tokens?$|tokeniz|(?:Url|Uri|Endpoint|Type|Name|Field|Label|Length|Count|Limit|Ttl|Path|File|Header|Prefix|Hint|Policy|Schema|Placeholder|ExpiresIn|ExpiresAt|Expiry|Timeout|Storage|Mode|Strategy|Provider|Format|Algorithm|Version|Enabled|Required|Visible|Input|Location|Source|Kind)$/;

/** URL-shaped DB/queue keys hold a URL whose credentials the URL detector judges separately. */
export function isSecretKey(key: string): boolean {
  const k = key.replace(/^["'`$@]+|["'`]+$/g, '');
  if (!SECRET_KEY_RE.test(k)) return false;
  if (/(?:database|db|redis|mongo(?:db)?|amqp|rabbitmq)[_-]?(?:url|uri|dsn)$|^dsn$|conn(?:ection)?[_-]?str/i.test(k)) return true;
  return !NON_SECRET_KEY_RE.test(k);
}

/** Password-type keys: any non-placeholder literal is sensitive, even a plain word. */
export function isPasswordKey(key: string): boolean {
  return /passw(?:or)?d|passwd|passphrase|(?:^|[^a-z])pwd(?:$|[^a-z])|(?:^|[_.-])pass$|secret/i.test(key);
}

/** Unquoted values that are code, types or keywords rather than literal data. */
export function isCodeLike(v: string): boolean {
  return (
    /^[A-Za-z_$][\w$]*(?:\??\.[\w$]|\[|\(|::)/.test(v) ||
    /^(?:true|false|null|nil|none|None|undefined|this|self|new|await|require|import|function|async|return|typeof|void|yield|lambda|def|fn|string|number|boolean|bool|str|int|float|bytes|any|unknown|object|Optional|String|Number|Boolean)$/.test(v) ||
    /^[([{!&|?<>=+*/%-]/.test(v)
  );
}

/** Config words / numbers / URLs a secret-named key often holds that are not secrets (detection only). */
export function isBenignConfigValue(v: string): boolean {
  return (
    /^(?:true|false|null|undefined|none|default|enabled?|disabled?|on|off|yes|no|development|dev|production|prod|staging|local(?:host)?|debug|info|warn(?:ing)?|error|trace|verbose|required|optional|bearer|basic|jwt|oauth2?|header|cookie|query|body|session|memory|redis|localstorage|sessionstorage|inherit)$/i.test(v) ||
    /^\d[\d._-]*$/.test(v) ||
    /^https?:\/\/[^\s:@/]+(?:[/:?#][^\s@]*)?$/.test(v) ||
    /^(?:\.{0,2}\/|~\/)[\w./-]+$/.test(v)
  );
}

// ---- Detection-only value / key filters (redaction never calls these) ----

const SEMVER_PART_RE = /^(?:[~^]|>=?|<=?|=|v)?\s*(?:\d+(?:\.(?:\d+|x|\*))*(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?|[xX*])$/;
const DIST_TAG_RE = /^(?:latest|next|beta|alpha|canary|rc|dev|nightly|stable|experimental)$/i;
const PKG_SPEC_RE = /^(?:workspace|npm|file|link|catalog|portal|patch|jsr):/i;
const GIT_SPEC_RE = /^(?:git\+(?:https?|ssh|file):\/\/|git:\/\/|github:|gitlab:|bitbucket:)[^\s@:]*(?:@[\w.-]+)?[^\s:]*$/i;

/** A package-manager version / range / dist-tag / protocol spec: never a secret. */
export function isVersionSpec(v: string): boolean {
  const t = v.trim();
  if (!t) return false;
  if (DIST_TAG_RE.test(t) || PKG_SPEC_RE.test(t)) return true;
  if (GIT_SPEC_RE.test(t) && !/\/\/[^/\s@]*:[^/\s@]*@/.test(t)) return true;
  const parts = t.split(/\s*\|\|\s*|\s+-\s+|\s+/).filter(Boolean);
  return parts.length > 0 && parts.every((p) => SEMVER_PART_RE.test(p));
}

/** A run of 16+ token-like characters with high entropy (a possible embedded secret). */
function hasTokenRun(v: string): boolean {
  for (const m of v.matchAll(/[A-Za-z0-9+/=_-]{16,}/g)) if (entropy(m[0]) > 3.5) return true;
  return false;
}

/** UI text / messages: prose with whitespace and no embedded token. */
export function isProse(v: string): boolean {
  if (!/\s/.test(v.trim())) return false;
  const t = v.trim();
  const words = t.split(/\s+/).length;
  const looksProse = words >= 3 || /^[A-Z][a-z]/.test(t) || /[.!?:]$/.test(t);
  return looksProse && !hasTokenRun(t);
}

/** Lowercase words joined by `_` or `-`, no digits (`password_signin`, `email-signin`). */
export function isWordIdentifier(v: string): boolean {
  return /^[a-z]+(?:[_-][a-z]+)+$/.test(v);
}

/** UPPER_SNAKE environment variable name (`SUPABASE_SERVICE_ROLE_KEY`). */
export function isEnvVarName(v: string): boolean {
  return /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(v);
}

const BENIGN_ENUM_RE =
  /^(?:same-origin|same-site|cross-origin|include|omit|no-cors|cors|strict|lax|none|required|optional|hidden|text|password|email|current-password|new-password|off|on|bearer|basic|true|false|null|undefined)$/i;

/** Meta-segment keys (`passwordError`, `tokenEnv`, `passwordMinLength`): not secret-bearing. */
const META_SEGMENT_RE = /^(?:error|message|msg|label|placeholder|hint|text|title|field|input|name|env|envvar|var|type|url|path|policy|length|min|max|regex|pattern|id)$/i;

export function isMetaKey(key: string): boolean {
  const k = key.replace(/^["'`$@]+|["'`]+$/g, '').replace(/([a-z0-9])([A-Z])/g, '$1_$2');
  const segs = k.split(/[_.-]/).filter(Boolean);
  const last = segs[segs.length - 1] ?? '';
  return segs.length > 1 && META_SEGMENT_RE.test(last);
}

/** Detection-only: values that are never secrets whatever the key (versions, UI text, enums, env names). */
export function isNonSecretValue(v: string): boolean {
  return isVersionSpec(v) || BENIGN_ENUM_RE.test(v) || isProse(v) || isWordIdentifier(v) || isEnvVarName(v);
}

const DIGITS_WRAP = '01234567890123456789';
const LETTERS = 'abcdefghijklmnopqrstuvwxyz';

function hasAscendingRun(body: string, alphabet: string, min: number): boolean {
  let run = 1;
  for (let i = 1; i < body.length; i++) {
    const a = alphabet.indexOf(body[i - 1]!);
    // Prefer the position that continues the run (digits wrap, so '0' and '9' appear twice).
    let cont = false;
    for (let j = alphabet.indexOf(body[i]!); j >= 0; j = alphabet.indexOf(body[i]!, j + 1)) {
      for (let k = alphabet.indexOf(body[i - 1]!); k >= 0; k = alphabet.indexOf(body[i - 1]!, k + 1)) {
        if (j === k + 1) cont = true;
      }
    }
    run = a >= 0 && cont ? run + 1 : 1;
    if (run >= min) return true;
  }
  return false;
}

/**
 * Detection-only: a provider-shaped key whose body is a documentation example
 * (sequential / repeated characters, or example-ish words). Still redacted everywhere.
 */
const EXAMPLE_WORD_RE = /example|sample|dummy|fake|placeholder|your|redacted|xxxx/gi;

/**
 * A live-mode secret key (`sk_live_`, `rk_live_`) that still carries a real key body after the example-ish words are taken out:
 * 16+ characters of mixed-case letters and digits with high entropy. 0.8.0 dropped `sk_live_51EXAMPLE…<real body>` because the
 * literal contained "EXAMPLE"; a key in that shape works whatever word sits inside it, so it is reported.
 */
export function isLiveKeyDespiteExampleWord(value: string): boolean {
  const m = /^(?:sk|rk)_live_([A-Za-z0-9]+)$/.exec(value.trim());
  if (!m) return false;
  const rest = m[1]!.replace(EXAMPLE_WORD_RE, '');
  if (rest.length < 16 || /(.)\1{5}/.test(rest)) return false;
  if (!/[a-z]/.test(rest) || !/[A-Z]/.test(rest) || !/\d/.test(rest)) return false;
  if (hasAscendingRun(rest.toLowerCase(), DIGITS_WRAP, 8) || hasAscendingRun(rest.toLowerCase(), LETTERS, 8)) return false;
  return entropy(rest) >= 3.5;
}

export function isExampleKeyBody(value: string): boolean {
  if (isLiveKeyDespiteExampleWord(value)) return false;
  const body = value.replace(/^(?:[A-Za-z]{2,10}[_-])+/, '').toLowerCase();
  if (body.length < 8) return false;
  if (/(.)\1{7}/.test(body)) return true;
  if (/example|sample|dummy|fake|placeholder|your|redacted|xxxx/.test(body)) return true;
  return hasAscendingRun(body, DIGITS_WRAP, 8) || hasAscendingRun(body, LETTERS, 8);
}
