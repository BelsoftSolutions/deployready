# Changelog

## 0.8.5

### Fixes
- A middleware whose name sounds like a guard but whose body only records the visitor and always calls `next()` is no longer read as a sign-in check. This removes false live "login bypass" criticals, and static scans now report missing sign-in checks on the routes behind it. Only Express `(req, res, next)` functions found in the project are judged; anything else is read by name as before.
- GitHub Action: running it twice in one job no longer fails on the report upload. Later runs upload `deployready-report-2`, `-3` and so on, with a matching SARIF category.

### Listings
- Metadata for the official MCP registry (`server.json`, `mcpName` in `package.json`).
- GitHub Action renamed to "DeployReady Security Scan". `uses:` lines do not change.

## 0.8.4

Windows line endings, first-run polish, a self-test for the GitHub Action and safer MCP folder picking. No new runtime dependencies. Findings on LF checkouts are unchanged from 0.8.3.

### Fixes
- Windows line endings (CRLF): source files are read with LF line endings, so a CRLF checkout gives the same findings as an LF one. This removes a false SQL injection report on a safe Python placeholder query.

### First run
- Next-step commands match how you started the tool: `npx deployready ...` or `npx deployready@latest ...` when run through npx, `deployready ...` when installed.
- A scan or report pointed at your home folder, a folder above it or the drive root now stops with a message instead of reading everything under it. Set `DEPLOYREADY_SCAN_HOME=1` to scan it anyway. CI runs are not affected.

### MCP
- The server picks the project folder from the client's workspace and refuses the home folder and filesystem root, and it now offers built-in prompts. See docs/MCP.md.

### GitHub Action and CI
- CI now runs the Action against the packed package of the change itself on Linux and Windows, with a clean app that must pass and a vulnerable one that must fail, and runs the benchmark a second time with CRLF line endings.
- Pinned actions updated: setup-node 7.2.0, github-script 9.0.0, codeql-action/upload-sarif 4.39.5, upload-artifact 7.0.2. These run on Node 24, so self-hosted runners need Actions Runner 2.327.1 or newer.

### Also
- Dependencies: `@modelcontextprotocol/sdk` 1.32.3; development lockfile patch updates.

## 0.8.3

Fewer false reports, after running the built package on a set of real open-source apps, plus dependency advisories and documentation. Some scan results and scores change; no new runtime dependencies.

### False reports and noise removed
- Missing auth: a route that only runs a deny-all handler is closed; Hono guards apply to chained and mounted routes (and findings point at the right line); imports written as `.js` resolve to the TypeScript file; signed-out password recovery and reset posts are public by design (a reset on a named account is still reported).
- SQL: hashed values, bound replacements and allow-listed Python identifiers are trusted or lowered to info (only when the check always runs before the query and the list does not come from the request); down scripts and rollback scripts kept outside the applied migrations are not replayed (timestamped files in `supabase/migrations` always are); hand-run `migrate-` / `backfill-` scripts report at info, never files that serve requests.
- Secrets: Firebase web `apiKey` in a multi-line config (also in git history), Razorpay key ids, translation labels and example tokens in doc comments are no longer reported as secrets. `.env` wording no longer claims a secret where none was found.
- `.env` "not gitignored" now follows real gitignore rules across all `.gitignore` files.
- `renderToString` of plain JSX is not an XSS sink, and through a component of your own it is a note; `http://` links to hosts without a dot are not reported.
- Missing auth: two Hono routers exported by one file are judged by their own mounts, so a public one no longer makes the guarded one look unprotected.
- NoSQL: a MongoDB `$where` built only from values cast to numbers is listed as info instead of a warning.

### Fixes
- Guided session: it no longer exits silently at the first yes/no question on Linux and macOS, and it now includes the git-history secret, Firebase rule and Supabase migration findings that `analyze` reports.
- Two different secrets removed from the same file now have separate finding ids, so neither drops out of the guided session's list and score.
- AI review: findings that only repeat a scanner finding are dropped, and Ollama is given a context window large enough for the report, so it no longer describes a cut-off one.

### Also

- Dependencies: `axios` now requires `^1.22.0` (past advisory GHSA-6746-99mh-37fc), and this repository's lockfile moves `axios` to 1.23.0 and `hono` to 4.13.28.
- README rewritten as a short guide; the full reference moved to docs/REFERENCE.md. It now says that the bare `npx deployready@latest` runs a quick scan and that the guided session is `npx deployready@latest interactive`.
- GitHub Action examples point at this release, and a test keeps the pins and the documented version true.
- CI and publish workflows use `actions/checkout` 7.0.1.
- SECURITY.md lists 0.8.x as the supported line.

## 0.8.2

Live-testing release. It closes the gaps the 0.8.1 IDOR pilot found on real apps: writes that name the record in the JSON body, apps you can only sign in to through OAuth, Google or an emailed link, Supabase tables whose owner sits one foreign key away, and tRPC / query-parameter routes that needed a hand-written policy. No new runtime dependencies (Playwright stays optional and is installed on demand), no breaking changes.

### Write-type IDOR with the record id in the body (stateful, loopback only)
- New active tests for collection writes such as `PUT /api/expenses {"id": …}`, `DELETE /api/expenses {"id": …}` and `POST /api/chats/delete {"chatId": …}`: user A names user B's record id in the body, and the test counts as a violation only when B's read-back (the item GET, or B's own list) shows the change or the deletion. Rule `authz-unauthorized-write`, classes `cross-write` / `cross-delete`.
- Policy routes take `idField` (the body field, default `id`; a dotted path such as `json.id` for tRPC + superjson; a trailing `[]`, as in `id[]`, sends the id as a one-element array for handlers like `DELETE { id: [id] }`) and `op` (`update` / `delete`).
- A write or delete the app did not accept at all (HTTP 400, 422 or 5xx with the record unchanged) is **inconclusive** with a hint to check the body shape, never "denied as expected"; only 2xx-ignored or 401/403/404/405/409/410 count as a refusal. A test record the owner could not remove afterwards is named in the result.
- `auth supabase` writes the cookie format the app's own Supabase package reads: `@supabase/ssr` ≥ 0.5 (`base64-` cookies), older `@supabase/ssr` (raw JSON) and `@supabase/auth-helpers-*` (the array format). `--cookie-encoding auto` (the default) reads it from `package.json`.
- Supabase coverage that is "failed" or "untested" names the first 8 not-tested tables in the summary and says how many more there are; the scan notes list them all.
- Safety: these tests run only at `--safety-level stateful` (which already requires `"disposableEnvironment": true` and a loopback or owned host) **and** only against a loopback target; an owned remote host is not enough. The engine re-checks the level before every write case. Updates touch one text field of the owner's declared record and restore it; deletes only ever target a record the owner created for the test. `read-only` (the default), `controlled-active` and `passive` never send them. See docs/AUTHZ.md.

### Browser login for OAuth, Google and magic-link apps
- Playwright is optional and installed on demand: `--install-browser` (or `DEPLOYREADY_INSTALL_BROWSER=1`) installs it into `~/.deployready/runtime` (never into your project) and downloads Chromium on first use. Interactive terminals are asked first; CI is never installed into silently.
- `auth record` on a machine without a display now stops at once and lists the headless alternatives.
- New `deployready auth magic-link <name> --url --link-env`: opens an emailed sign-in link from an environment variable in a headless browser and saves the session once the app's origin holds it.
- New `deployready auth supabase <name>`: signs a Supabase test user in (password grant) and saves the session in the browser format (supabase-js localStorage entry and `@supabase/ssr` cookies), optionally checked in a browser. Identities can also use `"provider": "supabase"` to sign in at scan time without saving anything.

### Supabase cross-user test: configurable owners, foreign keys, and no false "passed"
- **Fix:** when the two-user test skipped tables (no owner column found), coverage still said "passed". It now says **untested**, lists every skipped table with the reason, and says "passed" only when every table in scope was tested and none leaked. A real leak in a table whose owner was one foreign key away was reported as passed in 0.8.1.
- Owner columns: `supabase.ownerColumns` (extra names) and `supabase.tableOwners` (`"chat_logs": "chatbot_id -> chatbots.user_id"`, a column name, or `"none"` for public-by-design tables) in `.deployready.json`, plus more built-in names (`user_auth_id`, `creator_id`, …).
- One foreign-key hop: a table without an owner column whose foreign key points at an owned table is tested through the parent (user B's own parent keys, then A's count under them).
- MCP `supabase_check_live` returns a `crossUser` result (`state`, `tested`, `leaked`, `notTested`, `excluded`, `notRun`).

### Route discovery: tRPC procedures and query parameters
- tRPC routers are read statically and every procedure becomes a route (`GET /api/trpc/session.getById`, `POST /api/trpc/session.rename`) with its input keys and transformer. tRPC procedures are used for `policy init` and the active test; they add no static missing-auth findings.
- Handlers' query parameters (`searchParams.get('userId')`, `req.query.userId`, `request.args.get(...)`) are recorded.
- `policy init` drafts them directly: `GET /api/trpc/session.getById?input={"json":{"id":":id"}}`, body-id writes for mutations that name their own record, and `GET /api/rate-limits?userId=:userId`. The tRPC catch-all handler and auth procedures are excluded. Policy query values can be JSON templates (`":name"` placeholders).
- tRPC answers (`{"result":{"data":{"json":…}}}`) are unwrapped when records are read back.

## 0.8.1

A trust release, driven by a hand-labelled run of 0.8.0 on 100 public apps (Supabase/Lovable, Node, Python and other stacks). It fixes places where DeployReady said more than it had checked, cuts the largest source of false criticals, and finds routes in more Python apps. No new runtime dependencies, no breaking changes.

### `feedback` never prints a key
- `deployready feedback` cut long lines **before** redacting them. A Supabase JWT on a long `.env` line lost its signature, no longer matched a key shape, and was printed (and put into the pre-filled issue link) while the text said "secrets redacted". Lines are now redacted whole and shortened afterwards.
- A last check masks any JWT or JWT fragment and any long random-looking token in the issue body and link, even when no secret pattern recognised it. Public keys are masked too: a feedback issue never needs a key's value.

### `verify` / `verify_all` no longer report "fixed" without proof
- If nothing in the project changed since the scan (MCP: a file-tree fingerprint taken when the scan started; CLI `--from`: no file newer than the report's `startedAt`), a finding that is missing from the re-check is reported **inconclusive** with the reason, never fixed.
- MCP `verify` on Supabase, Firebase and git-history findings now re-runs those scanners. In 0.8.0 it only re-ran the code scanner, so those findings always came back "fixed".
- `verify --from` with an id shared by several findings (for example two git-history findings) is reported as ambiguous instead of silently checking the first one.
- Dependency / engine findings: no more "AI-inferred finding" message with AI off. `verify_all` and `verify --from` call them fixed only when the dependency audit completed on the re-scan, and say so otherwise.

### Fewer false criticals from Gitleaks hits
- When Gitleaks is installed, each hit is now checked against the flagged line (Gitleaks runs with `--redact`, so DeployReady reads the value from the file). In 0.8.0 every non-generic Gitleaks hit was critical, and most of the false criticals in the benchmark were Supabase anon keys.
  - Lines whose only key-like values are public by design (a JWT with `role: anon`, publishable keys) are dropped, the same as the built-in detectors already did.
  - `curl` examples whose auth header value is a placeholder (`YOUR_API_KEY`, `<token>`, `your-api-key`, `${TOKEN}`) are dropped. Only the lines that carry the credential count.
  - Hits in test, mock, example or CI code that DeployReady's own detectors do not confirm are warnings (`possible-hardcoded-secret`), not critical.
  - `service_role` JWTs and values DeployReady's own detectors confirm stay critical.
- On the 20 Supabase/Lovable apps of the benchmark, Gitleaks criticals went from 65 to 2. Both remaining ones are committed `service_role` keys.

### Injection from request input is critical again
- `eval()` / `new Function()` / Python `eval()` / `exec()` called on request input in the same expression (`eval(req.query.expr)`), and SQL built by string concatenation, template strings or Python f-strings / `.format()` with request input in the query (`"... WHERE name = '" + req.query.name + "'"`, `f"... {request.args['id']}"`), are now **critical** and block READY. In 0.8.0 they were capped at warning, so an app with both could still be called READY.
- "Request input" means values read straight from the request: Express / Koa `req|request|ctx` `.query` `.body` `.params` `.headers` `.cookies`, Flask / Django / FastAPI `request.args` `.form` `.values` `.json` `.data` `.GET` `.POST` `get_json()` `query_params` `path_params`, `URLSearchParams.get()` and Hono `c.req.query()` / `.param()` / `.json()`. Parameterized queries, calls on constants and scripts outside the request path keep their 0.8.0 severity. Input that reaches the sink through a variable on another line is still a warning (marked "would be critical") until data-flow tracking can prove it.

### Live Stripe keys are reported even when they contain "EXAMPLE"
- A hardcoded `sk_live_` / `rk_live_` key was skipped in 0.8.0 if its literal contained a word like `EXAMPLE`, `sample` or `test`. If the rest of the key is still a full random key body (16+ mixed-case letters and digits), it is now reported as a critical hardcoded secret.
- Real placeholders stay quiet: `sk_live_xxxx…`, `sk_live_your_key_here`, `sk_live_EXAMPLE`, bodies made of words or runs like `1234567890abcdef`, plus public anon / publishable keys as before.

### Fewer false positives on Laravel, Django, Flask and CI files
Found by a second labelled run, on 19 apps in other stacks (Laravel/PHP, Rails, Go, Django/Flask/FastAPI, Firebase). Each fix is narrow, and each has a test showing the real finding next to it still fires.
- **CI database passwords no longer block release.** A database URL with a password in a CI-only file (`.github/workflows/`, `.ci/`, `.gitlab-ci.yml`, `compose.ci.yaml` / `docker-compose.test.yml` and similar) is now info, not critical, when the host is a CI service container (`@postgres`, `@db`) or localhost. That password only exists for the CI run. A remote database host, a provider key shape (Stripe, AWS, …), or the same URL in a normal compose or app file is still critical.
- **Laravel validation rules are not secrets.** `'password' => 'required|string|min:8|confirmed'`, `'token' => 'required|uuid'` and other `|`-separated rule lists are no longer reported as possible hardcoded secrets. The same goes for values that are code rather than a literal: `trans('auth.password')` labels, `.$request->input(…)`, DSNs built only from `{$vars}`, `Cookie::forget('name')`, and `document.cookie = "seen=true"`.
- **http:// URLs that are never fetched.** `insecure-http-url` now skips test files, translation/locale files, and namespace IRIs. Those are JSON-LD `@context` / `rel` / `xmlns` identifiers such as `http://joinmastodon.org/ns#` and `http://www.sitemaps.org/schemas/…`.
- **Open redirect: project sanitisers are recognised.** A Python redirect whose target went through a helper defined elsewhere in the project now counts as guarded. That covers a helper that calls `url_has_allowed_host_and_scheme` / `is_safe_url`, and a `*next*`/`*safe*`/`*redirect*` helper that parses the URL and checks the host. It works as an assignment (`next = get_next_path(raw)`) or a check (`if not safe_for_redirect(url): …`). A helper name that any definition in the project uses to pass request data through is not trusted.
- **`debug: true` in i18next and bundler configs** (`vite.config.ts` plugin options, `i18n.js`) is no longer reported as debug mode. A server `DEBUG = True` still is.

### Route discovery for Python route tables
- Django URLconf: `path()`, `re_path()` / `url()` (simple patterns with named groups), `include('app.urls')` across files, and Django REST Framework routers (`router.register`, list and detail routes under the `include(router.urls)` prefix).
- Flask `add_url_rule` (with `methods=` and the blueprint's `url_prefix`), Flask-RESTful `add_resource`, Werkzeug `Rule`, and literal route tables such as `("/path", SomeResource)` or `("GET", "/path")`.
- These routes are marked `source: "table"`: they count for route discovery, coverage and live checks, but auth is never judged from them (the handler lives elsewhere), so they add no `missing-auth-route` or IDOR findings.
- `@mock.patch('pkg.module.fn')` in tests is no longer read as a PATCH route.
- Example, on the benchmark's Python apps: Django apps that showed 0 routes now show 16–228 (babybuddy 109, healthchecks 143, Tandoor 144, linkding 57); isso 0 → 19, flaskbb 0 → 117; wger's 27 bogus PATCH routes from test mocks are gone (228 real routes found).

### Known limits (unchanged in this release)
- Node mount prefixes through re-exported router modules (for example `app.use('/api', routes.api)` where `routes` is an index file) are not followed yet.
- Go, Ruby, PHP and Elixir code still gets no code analysis, and the dependency coverage line can still say "passed" when an audit tool did not run. See docs/WHAT-WE-DONT-CHECK.md.

## 0.8.0

**BREAKING:** CI now fails on critical findings by default. `--ci`, `--json` and `--sarif` runs use `--fail-on critical` (exit code 2, `passed: false`); pass `--fail-on none` to keep the old report-only behaviour. A plain interactive `analyze` still exits 0 but prints a `Gate` line. See docs/CI.md.

A daily-driver release: quieter output you can trust, a fast default scan, plain-English findings, and tools for the places you actually work (PRs, pre-commit, your AI agent). No new runtime dependencies.

### Quiet by default, critical means proven
- Critical is now reserved for proven evidence: untrusted input reaching a dangerous sink, or a proven exposure of sensitive data or actions. "No guard found" findings are warnings, and findings behind a guard the scanner can follow are not reported.
- Hand-reviewed on public AI-built apps the rules had never seen: many false alarms removed across secrets, SQL injection, XSS, SSRF, open redirect, `missing-auth-route`, Supabase RLS / `SECURITY DEFINER` / views / storage, Firebase rules, TLS / eval / exec and env-file findings. Examples: execute revoked in a later migration (including `DO` loops), superseded or dropped policies, schema snapshot files, org-scoped views, expired JWTs in committed dumps, local dev database URLs, placeholder `?` lists, constant dollar-quoted SQL, router-level and cross-file auth guards, `requireAdmin*` / `*Guard` / `withAuth` helpers, Next.js layout and `middleware` matchers, Python `Depends` / decorators.
- Public-by-design reads (catalog tables, lead-capture inserts, caller-only role helpers) are warnings or info with the reason in the message.

### Gate, fixes and secrets you can trust
- `--ci` preset and a `critical` default gate for machine-readable runs; docs/CI.md covers exit codes, SARIF and a GitHub Action example.
- `--fix` is honest: it untracks and ignores `.env` files, re-scans, and prints "Fixed" only for findings the re-scan no longer reports. Source rewrites need `--fix-source`.
- Git-history secret scan (`secret-in-git-history`; `--no-history` or `DEPLOYREADY_HISTORY=0` to skip), secret types named in `env-not-ignored`, `secret-prefix-leak`, and reflected XSS.
- Supabase Edge Functions callable with the anon key (`edge-function-no-auth`), token vending, token-gated public functions (info), and `--deployed-functions` drift against the deployed `verify_jwt` flags (docs/SUPABASE-JWT-DRIFT.md).
- Proven-only critical tier: heuristic static criticals are reported as warnings with `wouldBe: "critical"` (docs/CRITICAL-TIER.md).
- An evaluation recall suite (`tests/gate-corpus`) with one app per issue class and clean apps that must produce zero criticals; docs/WHAT-WE-DONT-CHECK.md lists the limits.

### Hosted Supabase advisories and OpenAI-compatible AI
- `--supabase-hosted` (read-only, token never printed): leaked-password protection, OTP expiry, password policy, email confirmation, Postgres upgrade availability and the project's security advisors, as warnings; one info note when skipped. Rules `supabase-hosted-*`; docs/SUPABASE-HOSTED-CHECKS.md.
- AI: any OpenAI-compatible endpoint (`--ai-base-url`, `--ai-api-key-env`, `--ai-model`), a configurable Ollama host (`--ollama-host`, `OLLAMA_HOST`), and an opt-in `--ai-review-snippets` that sends one redacted flagged line per finding (default stays metadata only). The prompt now forbids clearing static findings and ranks authorization issues ahead of dev-only advisories. docs/AI-PRIVACY.md.

### Quick mode by default
- `deployready` (or `deployready quick`) runs a fast static scan with a short summary (p95 under 10 seconds on real apps); `--deep` runs everything and `--ci` is for pipelines. A parse cache speeds up repeat scans.

### Plain-English findings
- Every finding carries what can happen, how to fix it, and how to verify the fix, in plain language.

### Diff mode, pre-commit hook, PR mode
- `--diff [base]` reports only findings in files changed since a base ref (`--staged` for the next commit). `deployready hook install` adds a pre-commit hook that blocks new critical findings. The GitHub Action has a `pr-mode` input. See docs/DIFF-MODE.md and docs/HOOK.md.

### Agent setup
- `deployready init --agent` (alias `agent-init`) adds a short DeployReady section to your agent rule files (AGENTS.md, CLAUDE.md, Cursor, Copilot, Windsurf). New MCP tools: `explain`, `plan_fixes`, `verify_all`; `deployready verify <finding-id-or-rule>` re-checks one fix. See docs/AGENT-SETUP.md.

### Fix writes a regression test, policy init
- Fixes can come with a regression test that fails before the fix and passes after (docs/FIX-TESTS.md). `deployready policy init` drafts an authorization policy from the discovered routes into `.deployready.json`, marked as a draft to review (docs/POLICY-INIT.md).

### New checks
- `path-traversal` (JS/TS and Python), `supabase-filter-injection`, command injection through `promisify(exec)` wrappers, IDOR on server actions, and better Supabase Edge Function auth detection.

### Feedback and optional usage ping
- Issue templates for bugs, false positives and missed issues, and `deployready feedback` builds a redacted issue and prints it; it sends nothing.
- An opt-in usage ping is available and **off by default**. It sends a fixed, documented set of anonymous fields, never code, paths or findings, and is disabled in CI, `--json`, `--offline` and MCP. See docs/PRIVACY.md and docs/TELEMETRY.md. `DO_NOT_TRACK=1` always wins.

### Fixes
- Diff mode on Windows when the temp directory uses 8.3 short names.

## 0.7.1

A trust release: fewer false alarms on real AI-built apps, one level of cross-file data flow, and a hardened CLI. No new runtime dependencies.

### Cross-file data flow (JS/TS)
- User input that enters in a route and reaches the dangerous call in an imported helper (DAO, lib, util) is now followed one call deep for `ssrf`, `open-redirect`, `nosql-injection`, `llm-output-to-sink` and `server-action-no-auth`. Such findings carry `crossFile: true` and `related` locations in JSON, and `relatedLocations` in SARIF.

### Fewer false positives, from a hand review of 48 public AI-built apps
- Supabase: read-only `SECURITY DEFINER` helpers that return one boolean / number / id (`has_role`, `is_admin`) are a warning, not critical. Writes and row returns stay critical.
- Supabase: an `INSERT ... WITH CHECK (true)` policy (contact form, feedback, page views) is a warning, with a note on forged rows. Insert policies on tables whose row grants something (roles, memberships, credits, plans) stay critical. `roles`, `permissions` and `subscription_plans` tables with no per-user column are treated as reference data.
- Supabase: RLS and definer findings are info when the project talks to Postgres only through its own server code (Prisma, Drizzle, pg) and has no Supabase client.
- Edge Functions: sign-up, OAuth callback and email-link functions that read their state / token / code are a warning to review, not critical.
- `sql-injection`: tagged templates (`sql```, `Prisma.sql`, `$queryRaw```) are parameterized and no longer reported.
- `py-sql-fstring`: f-strings whose holes are module constants are not reported; table names and WHERE clauses composed from fixed fragments are a warning.
- `xss-sink`: only the code parts of the value are judged. Static HTML templates and literal HTML around an escaped value are not reported.
- `open-redirect`: targets that stay on the site (Host / X-Forwarded-Host as origin, `new URL(req.url)`, Flask `url_for(...) + "#tab"`, values passed through a `safe_*` helper) are not reported.
- `ssrf` (Python): a URL variable built on a fixed https host is path control only.
- Supabase: pg_dump schemas that write `RETURNS "trigger"` are read as trigger functions, not callable RPCs.
- Line rules ignore matches inside comments (commented-out code). Secret detection still reads comments.
- Injection and eval findings in `scripts/` are capped at warning, and the test-file downgrade is no longer undone for `sql-injection` / `command-injection`.
- The walker skips deploy and framework caches (`.firebase`, `.vercel`, `.netlify`, `.svelte-kit`, `.nuxt`, `.output`, `.turbo`) and Bolt's `.bolt` folder (discarded migrations). One real app went from 18 s and 1.2 GB to under 2 s.
- More in-handler guard shapes: `requireCapability(...)`, `withAuth(...)`, `getCurrentUser()`, Python `request.headers.get("authorization", "")`.
- `missing-auth-route`: Clerk middleware that runs `auth.protect()` for every route outside `isPublicRoute` counts as sign-in; an admin path under it is a warning to add a role check. Captcha verify routes are public.
- `idor-missing-ownership-check`: project access helpers (`_require_*_access(...)`, `check_*_permission(...)`) count as the ownership check.
- GitHub workflows: `choice`, `boolean` and `number` dispatch inputs are not script injection, and `secrets: inherit` is not a secret.
- `stripe-webhook-parsed-body`: the body variable is resolved in the handler that verifies it; `req.body` in a controller whose route is mounted elsewhere is info (check that the mount uses `express.raw()`).
- `payment-entitlement-on-redirect`: recording the checkout as `status: 'pending'` is not granting access.
- `weak-hash` / `py-weak-hash`: MD5 / SHA-1 for ids and cache keys is info; the HaveIBeenPwned range check is not reported.
- `py-sql-fstring`: generated `?` placeholders are not reported; a `field = ?` list is a warning.
- `cors-wildcard`: info on Supabase Edge Functions, which authenticate with a bearer token.
- `supabase-service-role`: generated Supabase types and server paths (`lib/supabase/server.ts`, `*-server/`) are not reported. `test-utils/` and `test-helpers/` count as test code.
- Supabase: pg_dump's quoted `WITH ("security_invoker"='true')` is read, so such views are not reported.
- Supabase sign-up triggers: only the value written to the role column is checked, so `raw_user_meta_data` copied into a name column next to a fixed `'user'` role is not privilege escalation.
- Encrypted env files (dotenvx, sops, gpg, age) are not reported as a committed `.env`. Feedback and waitlist POST routes are public.
- `missing-auth-route`: Clerk `createRouteMatcher` in `middleware.ts`, shared-secret header checks, router factories mounted behind auth, and FastAPI `Annotated[..., Depends(auth)]` aliases count as guards. HTTP client calls (`axios.get('/x')`) are no longer mistaken for routes.
- Secrets: the Supabase demo key (also as a service-role literal), the Userback widget token, storage signed-URL tokens (also in a `?token=` query), local dev database URLs, the Firebase web `apiKey`, `Basic user:pass` and word-built fixture tokens are not reported. Everything stays redacted in every output.

### Fixes
- A commented-out file could hang the scan for minutes (exponential regex backtracking in `'use client'` detection). Detection is now linear.

### Hardening
- `publish.yml` actions pinned by SHA and npm pinned; Dependabot for actions and npm.
- HTML report has a Content-Security-Policy with a hashed inline script.
- File edits are atomic (temp file + rename).
- `.deployready.json` is validated with a schema; its permissions are repaired; endpoint paths with `//`, `\` or an encoded authority are refused.
- `missing-auth-route` findings carry `endpoint` and a `METHOD path` dedupe key, so different routes no longer collapse into one.

## 0.7.0

New checks, built and tested against real public projects. Every rule has vulnerable and safe benchmark cases, and every hit on the real projects below was read by hand.

### Web vulnerabilities (JS/TS, and Python where noted)
User input is followed into a dangerous call within the same function:
- `ssrf`: a user-controlled URL reaches `fetch`, axios, got, needle, `http.get`, or Python `requests`/`httpx`/`urllib`. A constant origin with only the path interpolated is not reported, and neither is a host checked against an allowlist.
- `open-redirect`: user-controlled targets in `res.redirect`, Next.js `redirect`/`NextResponse.redirect`, `Location` headers, Flask and Django. A bypassable check such as `startsWith('/')` is a warning.
- `cors-reflected-origin`: the request's Origin is reflected while credentials are allowed (critical); reflection without credentials is a warning.
- `nosql-injection`: MongoDB `$where` built from a variable, and filters taken unsanitized from `req.body`/`req.query` (operator injection).
- `jwt-decode-as-auth`: `jwt.decode`/`jwtDecode`/`decodeJwt` used for an authorization decision with no verify call.
- `server-action-no-auth`: Next.js server actions that write to the database without an auth check.
- `unscoped-list-query`: a signed-in list query that returns every user's records although the data has an owner field.

### Live (active) checks
- `function-level-authz`: an admin-style GET route returns data to a test user whose token has no admin role, while anonymous requests are refused. With no role claim at all, it is a warning asking you to confirm.
- `unscoped-list`: with two test users, the first user's list contains records owned by the second user, proven by the owner field. Public lists without an owner field are never reported.
- Both checks appear in coverage as tested or untested with the reason. `verify` reports them fixed only when the check ran and passed.

### Payments (Stripe)
- `stripe-webhook-unverified` (critical): the handler acts on Stripe events without `constructEvent`.
- `stripe-webhook-parsed-body`: `constructEvent` is given an already-parsed JSON body.
- `payment-amount-from-client`: amount or currency comes from the request.
- `payment-entitlement-on-redirect`: the success page grants access without retrieving the session.
- `stripe-redirect-url-from-request`: success/cancel URLs are built from the request origin.
- `stripe-secret-in-client`: the Stripe secret key is used in client code.
- `stripe-missing-idempotency` (info).
- No findings on vercel/nextjs-subscription-payments. A copy of it with signature verification removed is reported as critical.

### Apps that call LLMs
- `llm-key-in-client`: a provider key in client code, or `dangerouslyAllowBrowser`.
- `prompt-injection-system-prompt`: user input in the system prompt.
- `llm-output-to-sink`: model output reaches `eval`, shell, SQL, HTML, `fetch` or the file system.
- `agent-tool-dangerous-capability`: tools that run shell commands, write files or run SQL without an allowlist or approval.
- `llm-route-no-auth-or-limit`: an LLM route with neither auth nor rate limiting. Missing token caps on such routes are reported separately as `llm-no-max-tokens` (info).
- `rag-no-tenant-filter` (info): vector search with no tenant filter.
- No findings on vercel/ai-chatbot, which authenticates and rate-limits.

### Supply chain and deployment
- GitHub Actions:
  - `gha-pull-request-target-checkout`: a "pwn request", where a privileged trigger checks out PR code.
  - `gha-script-injection`: `${{ github.event.* }}` used inside `run:`.
  - `gha-unpinned-action`: a warning only in workflows that hold secrets or write access, info otherwise.
  - `gha-excessive-permissions`, `gha-secrets-in-pr-workflow`.
- Dockerfile and compose: running as root, secrets in `ENV`/`ARG`, `curl | sh`, `ADD` from a URL, `:latest`, privileged containers, host network, mounted Docker socket.
- Terraform files (`.tf`) are now checked for hardcoded secrets.
- Opt-in Trivy and Checkov adapters for infrastructure-as-code misconfigurations (`--engines trivy,checkov`, user-installed; DeployReady never downloads them).
- `deployready sbom [path] [--output file]`: an offline CycloneDX 1.5 SBOM from package-lock, pnpm, yarn, requirements.txt, poetry.lock and uv.lock.

### Internals
- Static checks are pluggable (`src/analysis/checks/`). A check that crashes is recorded and makes static coverage inconclusive instead of silently passing.

### Measured
- Development benchmark: 321 cases, supported-rule precision 0.99 and recall 0.97. These cases were written alongside the rules, so the numbers are optimistic. No new holdout result is published for 0.7. The existing holdout has been seen by rule authors, and a fresh blind set comes before any new public claim.
- Critical findings on real projects, 0.6.1 → 0.7.0. The new ones are all real: SSRF, open redirect, `$where`.
  - OWASP NodeGoat: 5 → 8.
  - OWASP Juice Shop: 58 → 63.
  - Unchanged at 0: vercel/ai-chatbot, vercel/nextjs-subscription-payments, supabase-community/chatgpt-your-files, tiangolo/full-stack-fastapi-template, and the Express RealWorld app.
- Not detected: data flow across files (for example, a request value passed into a query in another module). Server actions that write through helpers in other files are also not seen.

## 0.6.1

This release fixes problems found by running DeployReady 0.6.0 on real public projects: OWASP NodeGoat and Juice Shop, vercel/ai-chatbot, vercel/nextjs-subscription-payments, supabase-community/chatgpt-your-files, firebase/friendlyeats-web, tiangolo/full-stack-fastapi-template, an Express RealWorld app, and our own website. Each problem has a regression test. On those 9 projects, critical findings went from 112 to 67 (offline static scan). The remaining ones are in the deliberately vulnerable apps (NodeGoat, Juice Shop) or are real committed keys and open Firebase rules. Please upgrade: 0.6.0 under-reported dependency advisories.

### Bugs
- **Dependency advisories were collapsed into one finding.** All advisories in a lockfile have the same file and no line, so they were de-duplicated into a single finding. On NodeGoat, 1 of 84 advisories was shown, so a CI gate could pass while critical advisories were hidden. Each (package, advisory) is now its own finding, with the chain that pulls it in ("Pulled in by: a > b"). Coverage counts advisories and packages. Baseline fingerprints for these findings no longer shift when one advisory is fixed.
- **Next.js routes were dropped when `next.config` computes `basePath`** (e.g. `process.env.X ? "/demo" : ""`). The route checks then never ran. Routes are now discovered with no basePath and a note; set the real one with `"next": { "basePath": "/x" }` in `.deployready.json`.
- **The live scan only looked at a few ports.** New `--url <url>` (loopback only) names where your app runs; `--active-url` and `--url` now serve as the default target for each other. Default ports now also include 5173 (Vite), 3001, 4200, 4321, 8787, 8888 and 5001. A saved copy of the old default list is upgraded.
- **`analyze --active` now reads `DEPLOYREADY_TOKEN` / `DEPLOYREADY_TOKEN_B`.** A token passed on the command line prints a warning, because it is visible in `ps` and shell history.
- `http://[::1]` is accepted as loopback.

### Fewer false alarms
- `session.exec(...)`, `cursor.execute(...)`, `regex.exec(...)` and other method calls are no longer reported as `eval`/`exec`. This removed 16 criticals on the FastAPI template.
- Dependency versions (`"jsonwebtoken": "^9.0.2"`) are not secrets. Neither are UI text ("Invalid password"), field and env-var names (`passwordError`, `tokenEnv: "DR_TOKEN"`), ternary values, fetch options (`credentials: 'same-origin'`), or Stripe-style example keys with sequential bodies. Detection only: redaction still masks everything it masked before.
- In JS/TS, prose and code samples inside strings, template literals and JSX text no longer trigger code rules (SQL injection, JWT secret, RLS disabled, service_role). SQL injection needs a real `${}` interpolation or a non-literal concatenation.
- `.env.example` / `.env.local.example` / `.env.sample` templates are not "committed .env". A tracked `.env` that holds only placeholder values (`changethis`, `${VAR}`, localhost URLs) is a warning, not critical.
- Publishable-by-design variables (`NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY`, anon keys, site keys, analytics ids, Sentry DSN) are not exposed secrets. A service-role key behind a public prefix stays critical.
- XSS sinks: constants, string literals and sanitized values are skipped. `JSON.stringify` (JSON-LD) is info with advice to escape `<`. Request-derived values are critical, everything else is a warning that asks you to confirm the HTML is trusted.
- Findings in test code (`tests/`, `*.test.*`, `test_*.py`, fixtures, mocks, stories) are info ("in test code, not deployed"). Findings in examples and docs are capped at warning. Committed provider keys and committed `.env` files keep their full severity.

### New
- `--exclude <glob>` (repeatable) and `"exclude": [...]` in `.deployready.json` skip paths. Excluded files are never read, and the count is shown in coverage.

## 0.6.0

### Real authorization testing (role/permission matrix)
- Describe who may do what in `.deployready.json` (`active.identities`, `active.policy`); `deployready policy init` drafts a policy from your routes (marked as a draft until you review it).
- `analyze --active` tests every resource against every identity: anonymous access, user → admin (function-level authorization), cross-user and cross-tenant reads (incl. `?userId=` and nested ids), list filtering, batch ids, exports, GraphQL. In disposable environments only: editing/deleting another user's record and mass assignment (e.g. `role: admin`), proven by reading the record back.
- A matrix in every report: allowed/denied as expected, violation (plain English + masked proof), inconclusive, untested. A violation needs leaked data or a read-back, never a status code alone.
- Docs: docs/AUTHZ.md.

### Log in once, test as real users
- `deployready auth record <name> --url …` opens a browser, you log in, the session is saved locally (0600, gitignored). `deployready auth login …` does scripted test-account logins (credentials from env only).
- Identities can use `session: "<name>"`; cookies and Bearer tokens (incl. Supabase `sb-*-auth-token`) are extracted automatically, expiry is detected, sessions are only sent to the origin they belong to. Playwright is an optional peer dependency. Docs: docs/AUTH-SESSIONS.md.

### Deeper Supabase checks
- Storage buckets and storage policies, SECURITY DEFINER functions (exposed, RLS-bypassing, missing `search_path`), views without `security_invoker`, privilege-escalating triggers, sensitive tables in the Realtime publication, default privileges and sensitive column grants, Edge Functions with `verify_jwt = false`. SQL cases confirmed on PostgreSQL 16.
- Drift detection: `--supabase-db-url <read-only url>` compares your migrations with the live database (e.g. "RLS enabled in migrations but disabled in the database"). Read-only session, catalog data only; never connects without the flag.

### Firebase rules proven in the official emulator
- `--firebase-emulator` runs your Firestore/Storage rules in the Firebase Emulator Suite (if firebase-tools and Java are installed) as anonymous, owner and another user, attaching request/response proof and confirming or downgrading static findings. Localhost and `demo-` projects only.

### Honest benchmarking
- New 46-case holdout set, never used for rule tuning (CI enforces that `src/` never references it), scored separately from the development corpus. DeployReady 0.5.0, Semgrep OSS and a plain LLM were run on it with pinned versions. Development corpus: 202 cases, supported-rule precision 0.98 / recall 0.95. Holdout: DeployReady precision 0.95 / recall 0.62 — the gap is real and shapes the next releases. See benchmark/HOLDOUT-RESULTS.md (methodology, raw outputs, limitations).
- End-to-end tests install the packed npm package and run the CLI, MCP stdio, SARIF, badge and exit codes; CI runs unit and e2e tests on Linux, Windows and macOS × Node 20/22/24.

## 0.5.0

This release fixes the problems found by an independent security audit of 0.4.0. Every audit finding was reproduced against the 0.4.0 code first and is now a regression test. Two of them affected DeployReady's own privacy and CI guarantees, so please upgrade.

### Security fixes in DeployReady itself
- **Secret redaction (privacy).** In 0.4.0 some credential formats could reach reports, AI prompts or MCP output unredacted: passwords inside raw JSON text, Supabase `sb_secret_` keys, GitHub fine-grained tokens (`github_pat_`), multi-line private keys, and passwords that merely start with words like "test" or "demo". Detection and redaction are now separate, many more formats are covered, and canary tests push a fake key of every type through every output channel (terminal, JSON, markdown, HTML, SARIF, fix prompts, MCP, AI prompts, logs, proof) and fail if any leaks.
- **CI baseline could let a new issue through.** A second secret in a file that already had an accepted one, or a warning escalating to critical, passed the baseline gate. Baselines (v2) now use move-stable, collision-resistant fingerprints that never contain secret values, track severity separately, and report new, escalated, reopened, expired and stale entries. v1 baselines still load with a migration warning.
- **MCP paths were not confined.** A tool call could scan or modify any directory, e.g. `apply_safe_fixes` with a path outside the project. Every path is now resolved (symlinks included) and must stay inside the server root.
- **`--yes` / `--json` sent data to external AI without consent.** External AI now needs an interactive yes, `--allow-external-ai`, or `"allowExternalAi": true`.
- **Opening the HTML report went through a shell**, so a project path containing `$(...)` could run commands. Reports now open without a shell.
- An AI-proposed fix can no longer write the `«REDACTED»` placeholder into your file in place of the real value.

### Accuracy fixes
- **Supabase RLS** is now migration-aware: migrations are replayed in order and only the final database state is judged (schemas, quoted names, renames, unlogged tables, ENABLE/DISABLE/FORCE, CREATE/ALTER/DROP POLICY, grants, always-true conditions such as `1=1`). On a reconstruction of the audit's 16 cases, 0.4.0 caught 1 of 10 insecure setups; 0.5.0 handles all 16, plus 22 more variations, with labels confirmed on a real PostgreSQL 16. Data sensitivity and `.deployready.json` settings (`publicTables`, `sensitiveTables`, `tenantColumns`, `exposedSchemas`) decide whether open reads are critical, need review, or are intended.
- **Authorization (IDOR) verdicts** compare responses field by field instead of whole bodies: changing timestamps or request ids no longer hide a leak, partial leaks are caught, a 404 that still contains another user's data is a finding, and an endpoint that merely echoes the requested id is no longer a false alarm. Verdicts: confirmed, suspected, verified-denied, inconclusive.

### Release state and coverage
- Every report now has a **release state** (ready, ready with accepted risks, review required, not ready, insufficient evidence) and **coverage per area** (passed, failed, untested, inconclusive, not applicable, each with a reason), separate from the score. A scanner step that errors can no longer look like a pass, an unverified AI critical can no longer hide behind 100/100, and an empty or unsupported project is "insufficient evidence", not "passed".
- `--fail-on-release-state <state>` gates on it (exit code 3 for insufficient evidence). Existing `--fail-on` behaviour and exit codes are unchanged.

### Safer active testing
- Safety levels: passive, read-only (default), controlled-active and stateful (only for environments you declare disposable). The DELETE/PATCH probe is now **off by default** (controlled-active).
- Request budget (200 by default), no cross-host redirects, side-effect-looking GET routes skipped, and `--dry-run` to preview planned requests.

### New: dependency vulnerabilities and engine adapters
- Dependency CVEs via npm/pnpm audit, plus OSV-Scanner and pip-audit when installed. Optional Gitleaks and Semgrep (opt-in, metrics off). Engines that fail show as coverage errors, never as clean results.
- Dependency checks contact the package registry with dependency names and versions (never source code) and say so every time; `--offline` skips them.

### Breaking: MCP server is least-privilege by default
- `deployready mcp` now registers only read-only, static tools: `scan`, `get_finding`, `verify` (static re-check), `score`, `supabase_check` (static).
- `apply_safe_fixes` needs `deployready mcp --allow-fixes` (e.g. `claude mcp add deployready -- npx -y deployready@latest mcp --allow-fixes`). Calling it without the flag returns an error naming the flag.
- Live checks need `--allow-live`: new `scan_live` and `supabase_check_live` tools; `scan(dynamic: true)` and `supabase_check(live: true)` are refused without the flag; `verify` only re-checks live findings with it.
- Every `path` argument is confined to the server root (realpath; `..`, other absolute paths and symlink escapes are refused). Previously a tool call could scan or modify any directory.
- Tool results carry `schemaVersion: 1` and a `dataNotice`; `get_finding` moved the file text from `file_content` to `untrusted_repository_content.file_content`, fenced by BEGIN/END markers. Tools carry `readOnlyHint` / `destructiveHint` annotations.

### Breaking: external AI consent
- `--yes` / `--json` no longer approve sending the redacted report to an external AI provider (API or claude/codex CLI). Use `--allow-external-ai` or `"allowExternalAi": true`; otherwise non-interactive runs skip AI and record it as untested coverage. `warnBeforeExternalSend: false` no longer skips the interactive prompt. Ollama needs no consent.

## 0.4.0

### Agent loop (MCP)
- New `deployready mcp`: a local MCP server for Claude Code, Cursor, Codex and Windsurf with `scan`, `get_finding`, `apply_safe_fixes`, `verify`, `score` and `supabase_check`. Your coding agent fixes, DeployReady verifies.
- Claude Code skill in `skills/deployready/SKILL.md`.

### Fix faster
- `fix --all` in the interactive shell and `analyze --fix` for CI/scripts: every safe deterministic fix in one pass, each re-verified.
- Backups now go to `.deployready/backups/` (gitignored) instead of next to your files.

### Proof, not guesses
- Live and active findings carry reproducible proof: a redacted curl request, status, response excerpt and a control request. Shown in the terminal, `show`, markdown, HTML and JSON.
- Proof on every live finding, including slow endpoints, cache headers, version banners and stack-trace leaks.
- `verify` from the shell and the MCP server reads `DEPLOYREADY_TOKEN` / `DEPLOYREADY_TOKEN_B`, so an agent can confirm live fixes too.
- `verify` returns `fixed`, `still-present` or `inconclusive`. A live finding only counts as fixed when the attack fails and a control request still works. (Before, verifying an active finding always reported fixed.)
- Safe detection of unauthenticated DELETE/PATCH routes on localhost (non-existent record id, no body, random-path control).
- Ownership guard: active probes only target localhost unless you pass `--active-url` with `--i-own-this-target <host>` (or `ownedTargets` in config).

### GitHub Action and SARIF
- `uses: BelsoftSolutions/deployready@v0.4.0`: scans every PR, writes a job summary, keeps one updated PR comment, uploads the report, and fails the build at your `fail-on` level. Third-party actions are pinned to commit SHAs; inputs never reach shell scripts directly. See docs/GITHUB-ACTION.md.
- `analyze --sarif <file>` writes SARIF 2.1.0, so findings show in GitHub's Security tab.

### Firebase
- Static checks of `firestore.rules`, `storage.rules` and Realtime Database rules: open rules, test-mode rules with an expiry date, "signed in is enough" rules on user-owned paths, recursive wildcards. Committed service-account keys are critical. The public web `apiKey` is (correctly) not flagged. See docs/FIREBASE.md.

### Supabase
- Static: service_role keys in client-side code or public env vars are critical.
- Live (`--supabase`), read-only and counts-only, only for a local project or one you prove you own (service key or access token): tables readable by anon, anon-callable RPC functions, public buckets, sign-up settings, and opt-in two-user cross-read. See docs/SUPABASE.md.

### Accuracy
- Static IDOR detection (`idor-missing-ownership-check`): handlers that load, update or delete a record by id from the request with no ownership or tenant check. Confirm with the live two-user test.
- New rules: hardcoded JWT signing secrets (critical), Flask `SECRET_KEY` literals, secrets in `NEXT_PUBLIC_`/`VITE_` variables, routes that change data or expose /admin with no auth check.
- RLS checks now fire when a Supabase project never enables RLS, and flag tables with RLS but no policy and `using (true)` policies.
- `.env` is critical only when it is tracked or in git history; an untracked, un-ignored `.env` is a warning.
- Fewer false positives on parameterized queries, header-derived tokens, comparisons and server-only Supabase modules.
- New labelled benchmark (133 cases: vibe-coded apps, IDOR, Firebase): precision 0.88 -> 0.96, recall 0.85 -> 0.94 on supported rules. Comparison with Semgrep and a plain LLM in benchmark/COMPARISON.md.
- `deployready badge` prints a README score badge; every finding has a copy-paste fix prompt for your coding agent.

### Security
- `follow-redirects` updated past a high-severity advisory.

## 0.3.0

### Security accuracy
- Fewer false positives in the dynamic and active checks, in SQL-injection detection and in secret-in-response detection; the scan now reports what it could not verify instead of guessing.
- Rate-limit probe no longer goes silent on POST-only login routes and skips HTML login pages.
- Fix application hardened: paths are confined to the project, a backup is written first, and the result is syntax-checked.

### No guessing of routes
- DeployReady now only requests routes it discovered (from your code, an OpenAPI/Swagger file on disk, or links advertised by responses it already fetched). It never invents paths.
- New opt-in common-path probe (`--probe-common-paths` or `probeCommonPaths` in config, off by default) with strict evidence rules and a confirmation step.
- Better route discovery: mount prefixes, more Express route styles, Next.js file routes, NestJS decorators, and FastAPI/Flask guard detection.

### AI providers
- New Claude (CLI login) and Codex (CLI login) providers: use your own installed `claude` / `codex` CLI and plan, no API key. A new provider and login step in `init` and the interactive menu shows login status and can start the CLI's own login.
- The CLIs run text-in/text-out only: tools off, empty temporary folder, minimal environment. No source files are sent and DeployReady never reads CLI credentials.
- Codex is enabled by default; turn it off with `"codexEnabled": false` in `~/.deployready/config.json`.
- AI findings stay unverified and never change the score or the CI gate.

### Tests
- Test suite grown to 1,000+ tests, with a labelled false-positive/false-negative benchmark (run in CI) and a coverage floor.
