# Hosted Supabase checks (`--supabase-hosted`)

Some of the most common Supabase mistakes are not in your repo at all: they are settings on the hosted project. This opt-in check asks the Supabase Management API, **read-only**, and turns what it reports into findings.

```bash
export SUPABASE_ACCESS_TOKEN=...        # a personal access token, see "Least privilege"
npx deployready@latest analyze . --supabase-hosted
# or name a different variable, and the project explicitly:
npx deployready@latest analyze . --supabase-hosted --supabase-token-env MY_SB_TOKEN --project-ref abcdefghijklmnopqrst
```

## What it checks

| Rule | Reported when | Severity |
|---|---|---|
| `supabase-hosted-leaked-password-protection` | Auth config says `password_hibp_enabled: false` | warning |
| `supabase-hosted-otp-expiry` | `mailer_otp_exp` or `sms_otp_exp` is above 3600 seconds | warning |
| `supabase-hosted-password-policy` | `password_min_length` is below 8 (warning); below 10 with no required character classes (info) | warning / info |
| `supabase-hosted-email-confirm` | `mailer_autoconfirm: true` (sign-up without proving the email) | warning |
| `supabase-hosted-postgres-upgrade` | the upgrade-eligibility endpoint reports an upgrade is available (eligible, with target versions) | warning |
| `supabase-hosted-advisor` | one finding per security advisor (lint) the platform computed (RLS disabled, exposed views, mutable `search_path`, ...). `ERROR` and `WARN` become warnings, `INFO` stays info | warning / info |

All of these are configuration advisories. They are **never critical** and never promoted: the critical tier is for proven exploitation (docs/CRITICAL-TIER.md), and a hosted setting is not proof of that. None of the ids is in `CRITICAL_ALLOWED`, so a new rule cannot gate a deploy as critical by accident.

We only flag what the API reports. A field the API does not return produces nothing, and the Postgres check does no version arithmetic of its own: it relays "an upgrade is available". It does not say whether your version is vulnerable.

## Project ref

In order: `--project-ref`, `project_id` in `supabase/config.toml` (only when it looks like a real 20-letter ref; the local name `supabase init` writes is ignored), the host of `--supabase-url`/`SUPABASE_URL`/the project URL found in the code, `VITE_SUPABASE_URL` and similar in `.env`, `.env.local`, then `supabase/.temp/project-ref`.

## Least privilege

- Use a **personal access token** with the narrowest scope your Supabase account offers (a token for an account or organization that can only see this project is best). The checks only send `GET` requests to `/v1/projects/{ref}/config/auth`, `/upgrade/eligibility` and `/advisors/security`.
- **Do not use the `service_role` key, the database password or a database URL.** This feature does not need them, and you should not paste a service-role key into CI for it.
- In CI, store the token as a secret, expose it to this one step only, and prefer a dedicated read-only account. Pass its variable name with `--supabase-token-env`; the flag takes the **name** of an environment variable, never the token itself, so the token is not in your shell history or process list.
- The token is sent only in the `Authorization` header to `https://api.supabase.com`. It is never printed, logged, written to reports or sent to an AI model; error text is redacted.
- If the token cannot read one endpoint (HTTP 403 or 404), the rest still run and the report says which were not readable. A refused token (401) stops the check with a note.

## Offline, no token, no ref

Nothing runs by default: without `--supabase-hosted` no request is made. When you opt in but cannot be served (no token, `--offline`, no project ref, token refused), the run records **one** info note, "Hosted Supabase checks skipped: ...", and still completes. It is a note, never scored and never counted by the CI gate. It is not a pass.

## Tests

`tests/p14-supabase-hosted.test.ts` runs the client against a local mock server serving a recorded cassette (`tests/fixtures/supabase-hosted/cassette.json`, the payload shapes the endpoints return) and asserts the requests are read-only `GET`s, the token only appears in the header, and the findings and severities are right.
