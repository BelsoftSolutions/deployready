# Usage stats (telemetry)

DeployReady can send one tiny anonymous "ping" after a scan so the maintainers can see how many installs keep being used. **It is off by default.** Nothing is sent unless you run `deployready telemetry on`.

## Turn it on or off

| Command | Effect |
|---|---|
| `deployready telemetry on` | Turn it on and create a random install id |
| `deployready telemetry off` | Turn it off and delete the install id |
| `deployready telemetry status` | Show whether it is on and whether something is blocking it |
| `deployready telemetry reset` | Replace the install id with a new random one |

On your first interactive scan DeployReady prints one line asking whether you want to opt in. It is asked once and never again, and the answer is "no" unless you run `telemetry on`.

## When nothing is ever sent (even if you turned it on)

- `DO_NOT_TRACK=1` or `DEPLOYREADY_TELEMETRY=0` is set
- running in CI (`CI` is set, or `--ci`)
- `--json` output
- MCP mode
- `--offline`
- stdout is not a terminal (a pipe or a log file)

The same conditions mean DeployReady never even asks.

## What is sent

One HTTPS POST per scan, at most 2 seconds, never retried, failures ignored. Exactly these fields:

| Field | Meaning |
|---|---|
| `v` | Payload format version (`1`) |
| `installId` | Random UUID made when you opt in; not derived from you or your machine |
| `version` | DeployReady version |
| `os` | Operating system family (`linux`, `darwin`, `win32`) |
| `nodeMajor` | Node.js major version |
| `command` | `quick`, `analyze`, `deep`, `ci`, `mcp`, `diff` or `hook` |
| `counts` | Number of findings per severity: `critical`, `warning`, `info` |
| `releaseState` | The release verdict word, for example `not-ready` |
| `durationMs` | How long the scan took |
| `day` | The date, `YYYY-MM-DD` (UTC) |

Example:

```json
{"v":1,"installId":"3f2b8c1e-5a47-4d0e-9c1a-7b6e2d4f8a10","version":"0.8.0","os":"linux","nodeMajor":22,"command":"quick","counts":{"critical":2,"warning":3,"info":4},"releaseState":"not-ready","durationMs":1234,"day":"2026-05-04"}
```

## What is never sent

Code, file contents, file or folder names, paths, repository names, finding text, rule ids, secrets or tokens, hostnames, environment variable values, error messages. The receiver sees your IP address as any web server does; it is not stored by design (see "Receiver").

## Receiver

The endpoint is `https://telemetry.deployready.dev/v1/ping` (placeholder until the maintainer publishes the receiver). Set `DEPLOYREADY_TELEMETRY_URL` to send somewhere else, for example your own test server. The receiver code will live in the DeployReady repositories and be open for inspection. If the endpoint cannot be reached, nothing else changes.

## Retention

TBD by the maintainer.

See also [PRIVACY.md](PRIVACY.md).
