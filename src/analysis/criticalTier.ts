/**
 * Proven-only critical tier.
 *
 * `critical` means "we have evidence this is exploitable as found", because it is what `--fail-on critical` gates a deploy on.
 * A static rule may emit critical only if it is listed in CRITICAL_ALLOWED. Every other static finding that arrives as critical is
 * capped at warning here, with `wouldBe: 'critical'` and a sentence in the description saying why. A new rule is therefore a warning
 * until it is promoted by adding it to CRITICAL_ALLOWED (criterion in docs/CRITICAL-TIER.md).
 *
 * A static finding that carries `proven: true` (the rule proved the exploitable condition on this very finding, e.g. reflected XSS) also keeps its critical (payment-amount-from-client when nothing checks the caller, next-public-secret for a secret-named variable, env-not-ignored with secret-typed values, view-rls-bypass readable by anon, reflected xss-sink).
 *
 * Findings from live probes (`source: 'dynamic'`: the request that proves the issue is part of the finding) and from external engines
 * (`source: 'engine:*'`: advisories, their own severity) are not heuristic static matches and pass through unchanged. AI findings are
 * already info.
 *
 * The cap is applied in two places that call the same function: the end of the static scan (VulnerabilityDetector.scan, so the benchmark,
 * `verify` and diff mode see it) and SeverityScorer.apply (every other source that reaches the report). It is idempotent.
 */
import type { Finding } from '../types';

/** Rules allowed to emit critical from static analysis, and why. */
export const CRITICAL_ALLOWED: Readonly<Record<string, string>> = {
  // Earned: at least 3 reviewed critical true positives and critical precision >= 0.85 on reviewed real apps.
  'rls-permissive-policy': 'evidence',
  'storage-policy-permissive': 'evidence',
  'secret-in-git-history': 'evidence',
  'llm-key-in-client': 'evidence',
  'idor-missing-ownership-check': 'evidence',
  'storage-bucket-public': 'evidence',
  // Proof by construction: the finding shows the exploitable condition itself, not a guess about it.
  'hardcoded-secret': 'proof: provider-shaped credential (high-confidence detector only)',
  'firebase-service-account-committed': 'proof: committed service-account private key',
  'rls-not-enabled': 'proof: table in the exposed schema with no RLS after replaying migrations',
  'payment-marking-rpc-open': 'proof: anon-callable function that marks an order paid',
  'firebase-rules-open': 'proof: the rules text itself lets anyone write (or read everything via a recursive wildcard); clearly public content collections are emitted as warnings',
  'secret-handout': 'proof: an Edge Function puts a server-side secret env value into its response body (not behind an admin / signature / shared-secret gate)',
  'edge-function-token-vending': 'proof: public function mints a credential with the app secrets and returns it (no caller check, severity set by the rule)',
  'seed-account-password': 'proof: an HTTP-reachable seed function creates an admin account with a password written in its source',
  'secret-prefix-leak': 'proof: the response carries the start of a named environment secret',
  'auth-bypass-hardcoded-code': 'proof: an auth / OTP handler compares a request code or phone with a literal and, in the same function, creates a user or mints a session / token',
  'edge-function-no-auth': 'proof: public function that uses service/app secrets and checks no caller (includes token vending)',
};

/**
 * Rules that can emit critical from static analysis, were looked at, and stay capped at warning until they earn promotion.
 * The test in tests/w3c-critical-tier.test.ts requires every rule that can emit critical to be in one of the two lists, so a new
 * rule cannot be critical by accident.
 */
export const CRITICAL_CAPPED_REVIEWED: ReadonlySet<string> = new Set([
  'command-injection', 'cors-reflected-origin', 'cors-wildcard', 'debug-enabled', 'docker-secret-in-env', 'edge-function-token-gated', 'env-not-ignored', 'eval-usage',
  'flask-hardcoded-secret-key', 'gha-pull-request-target-checkout', 'gha-script-injection', 'grant-all-tables-anon',
  'grant-sensitive-column', 'insecure-random', 'jwt-decode-as-auth', 'jwt-hardcoded-secret', 'jwt-none-alg', 'llm-output-to-sink',
  'log-injection', 'missing-auth-route', 'next-public-secret', 'nosql-injection', 'open-redirect', 'path-traversal',
  'payment-amount-from-client', 'payment-entitlement-on-redirect', 'prompt-injection-system-prompt', 'py-eval-exec', 'py-insecure-random',
  'py-jwt-none', 'py-mktemp', 'py-os-system', 'py-pickle-loads', 'py-requests-noverify', 'py-shell-injection', 'py-sql-fstring',
  'py-weak-hash', 'py-yaml-load', 'realtime-table-exposed', 'rls-disabled', 'rls-self-update-privileged-column', 
  'security-definer-rls-bypass', 'security-definer-search-path', 'sql-injection', 'ssrf', 'stripe-redirect-url-from-request',
  'stripe-secret-in-client', 'stripe-webhook-parsed-body', 'stripe-webhook-unverified', 'supabase-filter-injection',
  'supabase-service-role', 'tls-verification-disabled', 'trigger-privilege-escalation', 'view-rls-bypass', 'xss-sink',
]);

/** Rules that only ever come from a live probe (`source: 'dynamic'`), which the cap does not touch. Listed so the registry test knows them. */
export const CRITICAL_LIVE_ONLY: ReadonlySet<string> = new Set([
  'auth-bypass', 'exposed-admin-route', 'secret-in-response', 'function-level-authz', 'unscoped-list', 'jwt-not-verified', 'privilege-escalation',
  'supabase-anon-read', 'supabase-cross-user-read', 'supabase-storage-anon-list', 'supabase-storage-public-bucket',
  'firebase-emulator-open-access', 'firebase-emulator-owner-check-missing',
  'drift-function-definer', 'drift-function-execute', 'drift-function-unmanaged', 'drift-grant-added', 'drift-realtime-added', 'drift-rls-disabled', 'drift-view-invoker',
]);

let enabled = true;
/**
 * Test hook: the detector-level unit tests assert what each rule emits before the tier, so the jest setup file switches the tier off
 * (tests/setup-no-critical-tier.ts) and tests/w3c-critical-tier.test.ts switches it back on. Never called by product code.
 */
export function setCriticalTierEnabled(on: boolean): void {
  enabled = on;
}

export function isCriticalAllowed(rule: string): boolean {
  return Object.prototype.hasOwnProperty.call(CRITICAL_ALLOWED, rule);
}

/** The finding with its severity capped when it is a heuristic static critical; the same object when nothing changes. */
export function tierFinding(f: Finding): Finding {
  if (!enabled || f.severity !== 'critical' || f.note || f.unverified || f.source !== 'static' || f.proven || isCriticalAllowed(f.rule)) return f;
  return {
    ...f,
    severity: 'warning',
    wouldBe: 'critical',
    description: `${f.description} Reported as a warning, not critical: heuristic, not proven. This rule has not yet shown the evidence needed to gate a deploy as critical (docs/CRITICAL-TIER.md), so confirm it by hand before treating it as exploitable.`,
  };
}

/** Cap every heuristic static critical in `findings`, in place. */
export function applyCriticalTier(findings: Finding[]): void {
  for (let i = 0; i < findings.length; i++) findings[i] = tierFinding(findings[i]!);
}
