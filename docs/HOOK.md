# Pre-commit hook

```
deployready hook install        # writes the pre-commit hook (respects core.hooksPath)
deployready hook status
deployready hook uninstall      # removes it; restores a hook that --force backed up
deployready hook install --force   # back up a foreign pre-commit hook as pre-commit.deployready-backup, then replace it
```

The hook is a small POSIX `sh` script (LF line endings, works with Git for Windows' sh):

```
npx --no-install deployready --diff --staged --hook
```

- It blocks (exit 1) only on NEW critical findings in staged files, prints at most 10 lines as `file:line rule title`, and tells you the bypass: `git commit --no-verify`.
- If DeployReady is not installed in the repository (no `node_modules/.bin/deployready`, not on PATH), the hook prints one warning and exits 0. A missing tool never blocks a commit; neither does an error inside the check. Install it with `npm i -D deployready`.
- It scans offline, without the dependency audit, to stay fast (about 1 to 2 seconds on a small project). Use `deployready --diff` for the full picture.
- It never overwrites a hook it did not write. If one exists, `install` prints how to chain it (add `npx --no-install deployready --diff --staged --hook || exit 1` to your own hook) and changes nothing unless you pass `--force`.

See [DIFF-MODE.md](DIFF-MODE.md) for how "new" is decided.
