# Proven-only critical tier

`critical` is what `--fail-on critical` (and `--ci`) gates a deploy on, so it has to mean "this is exploitable as found", not "this looks like a dangerous pattern".

## What the tier does

- A static rule may emit `critical` only if it is listed in `CRITICAL_ALLOWED` in `src/analysis/criticalTier.ts`.
- Any other static finding that arrives as critical is capped at **warning**. The finding keeps `wouldBe: "critical"` (visible in `--json`) and its description says "Reported as a warning, not critical: heuristic, not proven."
- The cap is applied centrally and is idempotent: at the end of the static scan, and in the severity pass every report goes through. A new rule is a warning until it is promoted.
- Not capped: findings from live probes (`source: dynamic`, where the request that proves the issue is part of the finding) and from external engines (advisories carry their own severity). AI findings are already info.
- `--fail-on critical` therefore counts only the capped severities.

## Promotion criterion

A rule moves into `CRITICAL_ALLOWED` when one of these holds:

1. **Evidence.** At least 3 reviewed critical true positives on real, independently reviewed apps, and critical precision of at least 0.85 (true positives over true plus false positives; "not applicable" verdicts are excluded).
2. **Proof by construction.** The finding itself demonstrates the exploitable condition and does not guess at it: a provider-shaped credential from a high-confidence detector, a committed service-account key, a table in the exposed schema with no RLS after replaying the migrations, an anonymous-callable function that marks an order paid, a public function that spends service or app secrets and checks no caller.

To promote a rule: add it to `CRITICAL_ALLOWED` with the reason, remove it from `CRITICAL_CAPPED_REVIEWED`, add or keep benchmark true-positive and safe twin cases, and note the review numbers in the release notes. To demote one, move it the other way.

`CRITICAL_CAPPED_REVIEWED` lists every rule that can emit critical and was reviewed but has not earned promotion. `tests/w3c-critical-tier.test.ts` fails when a rule that can emit critical in `src/` is in neither list, so a new rule cannot become critical by accident.

## Effect on the benchmark

Corpus expectations for capped rules now say `warning`. Detection (recall of the rule) is unchanged; recall of the critical severity on the development corpus drops because those cases are now warnings by design.
