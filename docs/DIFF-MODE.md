# Diff mode: scan only what changed

```
deployready --diff main                 # new findings in files changed since main (merge-base), plus uncommitted work
deployready --diff                      # same, against HEAD: staged + unstaged + untracked files
deployready --diff --staged             # only what the next commit will contain
deployready analyze . --diff origin/main --json --fail-on critical --sarif deployready.sarif
```

`--diff` works on the default command and on `analyze`.

## What is scanned and reported

1. Changed files: `git diff --name-only --diff-filter=ACMR <base>...HEAD`, plus staged, unstaged and untracked files.
2. Their importers, one level up (resolved with the same import graph the scan uses), capped at 200 files.
3. Project-wide analyses (Supabase RLS replay, route discovery, dependency audit) still run on the whole project, but a finding is reported only if its file is in the set above or it sits on a route a changed file defines.
4. Only findings that are NEW versus the base are reported. The base tree is checked out into a temporary `git worktree`, scanned with the same options, and findings are compared by their baseline fingerprints (same identity as `--baseline`, so moved lines do not count as new). The worktree is always removed.

Fallbacks, always with a printed note, never an error: outside a git repository it prints `not a git repository, running a full scan`; if the base cannot be checked out it shows every finding in the changed files instead of only new ones.

Exit codes follow `--fail-on` (default none): `2` when a reported new finding is at or above the threshold. `--json` adds a `diff` object (`base`, `changed`, `scanned`, `comparedToBase`, `notes`); `--sarif <file>` writes new findings only.

Options that matter for speed: `--no-deps --offline` skip the engines that contact a network service.

## GitHub Action (pull requests)

On `pull_request` events the action runs `--diff origin/<base branch>` (it fetches the base branch first) and the sticky comment lists only the new findings. Set `pr-mode: 'false'` for a full scan on every event. Other events are unchanged. The checkout needs enough history for a merge-base; the action fetches 1000 commits of the base branch and falls back to a full scan with a warning if that fails.

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }
- uses: BelsoftSolutions/deployready@v0.8.3
  with: { fail-on: critical }   # pr-mode defaults to 'true'
```

## Limits

- In staged mode, the scanner reads a temporary copy of the Git index (including unchanged tracked files for context). Unstaged and untracked content is excluded.
- A file renamed in the diff has a new path, so its old findings count as new.
