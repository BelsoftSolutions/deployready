# What DeployReady does not check

DeployReady is a pre-deploy check, not a security guarantee. This page lists the limits so a green result is not read as more than it is. Every scan also prints a coverage table that marks each area as passed, failed, untested or not applicable; trust that table over the score.

## It is not a runtime penetration test

- Static rules read your source, SQL, config and git history. They do not run your app.
- Live checks (`--url`, on by default only when an app is found on localhost) only request routes your code or OpenAPI file defines, plus links your running app advertises. Paths are not guessed unless you opt in to the common-path probe.
- Active authorization tests need your test users' tokens and are opt-in (`--active`, [docs/AUTHZ.md](AUTHZ.md)). Tests that change or delete data (cross-user writes, writes with the record id in the JSON body, mass assignment) run only at `--safety-level stateful`, which requires `"disposableEnvironment": true`; body-id writes additionally require a loopback target. On a shared, staging or production database they are refused, so those risks stay **untested** there, not passed.
- Write and delete tests prove a problem only when the owner's read-back shows the change. Writes that have no route to read the record back, nested body ids other than one dotted path (`json.id`), and records that cannot be created for a delete test are reported untested.
- tRPC procedures are found only in routers defined with `router({...})` in the project; `mergeRouters`, dynamically built and package-imported routers are not followed. Query parameters are read from JavaScript, TypeScript and Flask handlers, not from FastAPI `Query(...)` yet.
- A score of 100 means no confirmed findings in the areas tested, not that the app is secure.

## It cannot prove your business logic

- Pricing rules, entitlement design, approval flows, tenant models and "who should be allowed to do this" are decisions, not patterns. DeployReady flags well-known shapes (an amount taken from the client, a record fetched by id without an ownership check, a table with no policy) but cannot tell whether your intended rules are right.
- Data flow is followed within one function, plus one level of same-file and cross-file helpers where documented. Input that reaches a sink through several modules can be missed.
- Languages other than JavaScript, TypeScript and Python get no static analysis. IaC and containers are covered by a small set of rules and optional engines.

## Warnings are heuristic

- Only findings that are proven as found are `critical` ([docs/CRITICAL-TIER.md](CRITICAL-TIER.md)). A heuristic static finding that would have been critical is reported as a warning with `wouldBe: "critical"` in `--json`, because the scanner saw a dangerous pattern but did not prove it is exploitable.
- A warning is a prompt to look, not a verdict. Expect some to be safe in your context (a guard defined in another package, a table that is public by design). Use `--baseline` to record decisions.
- AI-written findings are marked unverified and never change the score or the CI gate.

## Hosted-project settings are not checked unless you give a token

- Static scans read the repository only. They do not know what is deployed.
- Hosted Supabase settings (leaked-password protection, OTP expiry, Postgres version advisories, deployed Edge Function `verify_jwt` flags, live RLS and grants) are not examined unless you opt in: `--deployed-functions` with a read-only access token or a recorded export for function drift ([docs/SUPABASE-JWT-DRIFT.md](SUPABASE-JWT-DRIFT.md)), `--supabase` for live checks ([docs/SUPABASE.md](SUPABASE.md)).
- Firebase checks read the rules files in your repo and do not connect to Firebase.
- The Supabase cross-user test (`--supabase-cross-user`) covers only tables whose owner it can find (a known owner column, `supabase.ownerColumns` / `tableOwners`, or one foreign-key hop). Others are listed as not tested and the area is reported untested, not passed. It reads; it never tests writes.
- Cloud accounts, DNS, TLS certificates on your real domain, WAF and CDN settings are out of scope.

## Dependencies

- Advisory coverage comes from the engines you have installed (npm/pnpm audit, OSV-Scanner, pip-audit) and is reported per lockfile. `--offline` and `--no-deps` skip them, and the coverage table then says so. A lockfile that audits zero packages although the manifest declares dependencies is reported as an error, never as a pass.

## Secrets

- Secrets are detected by provider shape and by assignment to secret-named identifiers. A secret in an unusual format with an innocuous name can be missed. Obvious placeholders and test fixtures are skipped on purpose.
- The git-history scan reads local history. A shallow clone has less history to scan, and `--no-history` or `DEPLOYREADY_HISTORY=0` turns it off. Removing a secret from the current files does not remove it from history: rotate it.
- Findings never print secret values; evidence names the file, line and secret type (and the commit for history findings).

## Gaps we know about

Missed issues and false alarms are tracked as feedback issues. `deployready feedback` builds a redacted report you can paste into one.
