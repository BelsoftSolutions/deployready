# Privacy

DeployReady is local-first. Your code is scanned on your machine.

## What stays on your machine

- Source code, file names and paths, findings, reports and your config (`~/.deployready/config.json`, owner-only permissions). API keys from environment variables are never written to disk.
- Anything shown in a report, log or export is passed through secret redaction first.

## What can leave your machine, and only when you ask for it

- **AI analysis** (off unless you configure a provider and allow it): a redacted report or snippet goes to the provider you chose. See the README, "AI".
- **Dependency audits** (not with `--offline`): package names and versions, never source code, go to the npm, OSV or PyPI advisory services.
- **Live and active scans**: requests go only to your own local app (or a host you explicitly confirm you own).
- **Usage stats**: off by default. If you run `deployready telemetry on`, one anonymous ping per scan: install id (random), version, OS, Node major, command, finding counts, release state, duration, date. Never code, paths, names or finding text. Full list and how to turn it off: [TELEMETRY.md](TELEMETRY.md).
- **Feedback**: `deployready feedback` only prints a redacted issue text and a link. You decide whether to open and submit it; DeployReady sends nothing itself.

## Switches that always win

`DO_NOT_TRACK=1` and `DEPLOYREADY_TELEMETRY=0` disable usage stats, as do CI, `--json`, MCP mode, `--offline` and non-terminal output.

## Questions

Open a Discussion on the DeployReady repository.
