# Using DeployReady in CI

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The gate passed (no findings at or above the fail-on severity), or no gate was requested. |
| `1` | Tool error (bad arguments, unreadable path, internal failure). |
| `2` | The gate failed: findings at or above `--fail-on` exist, the baseline is stale with `--strict-baseline`, or the release state is at or worse than `--fail-on-release-state`. |
| `3` | Insufficient evidence: a required check errored or did not run (only with `--fail-on-release-state`). |

## `--ci` and the default gate

```bash
npx deployready@latest analyze . --ci --no-ai --no-dynamic
```

`--ci` is a pipeline preset: non-interactive (`--yes`), and `--fail-on critical` unless you pass `--fail-on` yourself. The default for `--json`, `--sarif` and `--ci` is `--fail-on critical`. A plain interactive `analyze` still exits `0` but prints a `Gate` line saying whether it would have failed.

`critical` means proven, not suspected ([docs/CRITICAL-TIER.md](CRITICAL-TIER.md)), so a default of `critical` is meant to be safe to turn on without drowning a pipeline in heuristics.

| Option | Effect |
|---|---|
| `--fail-on critical` | the default in CI: exit `2` on any critical |
| `--fail-on warning` / `info` | stricter gates; pair with `--baseline` to grandfather existing findings |
| `--fail-on none` | never fail on findings (report only). Opt-out for exploratory runs; `passed` is then `true` |
| `--baseline <file>` / `--write-baseline <file>` | gate only on findings not in the baseline ([docs/BASELINE.md](BASELINE.md)) |
| `--fail-on-release-state <state>` | also gate on the release state; exit `3` when evidence is insufficient |
| `--offline` | skip every engine that uses the network |
| `--no-history` / `DEPLOYREADY_HISTORY=0` | skip the git-history secret scan |

`--json` output includes `failOn` and `passed`. Give CI a full checkout (`fetch-depth: 0`) if you want the history scan to see all commits.

## SARIF

```bash
npx deployready@latest analyze . --ci --no-ai --no-dynamic --sarif deployready.sarif
```

Writes a SARIF 2.1.0 file for GitHub code scanning or any SARIF viewer. Upload it even when the gate fails (use `if: always()`).

## GitHub Action

```yaml
name: DeployReady
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  deployready:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: BelsoftSolutions/deployready@v0.8.0
        with:
          path: .
          fail-on: critical
```

See [docs/GITHUB-ACTION.md](GITHUB-ACTION.md) for inputs and [docs/github-action-example.yml](github-action-example.yml) for the full example. Without the Action, the same gate is one command:

```yaml
- run: npx deployready@latest analyze . --ci --no-ai --no-dynamic --offline --sarif deployready.sarif
- if: always()
  uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: deployready.sarif }
```
