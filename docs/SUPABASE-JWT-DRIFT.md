# Edge Function JWT drift

`supabase/config.toml` can say `verify_jwt = true` while the hosted function was deployed with JWT verification off (for example with `--no-verify-jwt`). DeployReady compares the two and reports one `supabase-jwt-drift` finding per function deployed weaker than the repo intends (config true, or no entry, because the default is true).

Sources of the deployed state, neither needs the database service-role key:

- Management API: `deployready analyze . --deployed-functions` with `SUPABASE_ACCESS_TOKEN` set to a personal access token that can read the project's functions (read-only `GET /v1/projects/{ref}/functions`). The project ref comes from the project URL or `supabase/.temp/project-ref`.
- Recorded export for CI: `--deployed-functions <file>` or a checked-in `deployed-functions.json` (the JSON the API returns, `{ "slug": "verify_jwt" }` maps and `{ "functions": [...] }` also work). No network is used.

The `supabase (drift)` coverage row reports what ran. Schema drift (migrations vs the live database, `--supabase-db-url`) is a separate opt-in check, and live RLS proofs (`--supabase`) may need a higher privilege than JWT drift does.
