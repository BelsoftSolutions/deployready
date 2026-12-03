import { scanFiles, byRule } from './w2-helpers';

const sev = (f: Awaited<ReturnType<typeof scanFiles>>, rule: string): string[] => byRule(f, rule).map((x) => x.severity);
const wf = (on: string, run: string, extra = ''): Record<string, string> => ({
  '.github/workflows/ci.yml': `name: ci\non:\n${on}\n${extra}jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          ${run}\n`,
});

describe('w1o: gha-script-injection only where the event exists', () => {
  it('workflow_dispatch-only with github.head_ref is not critical', async () => {
    const f = await scanFiles(wf('  workflow_dispatch:', 'git checkout "${{ github.head_ref }}"'));
    expect(sev(f, 'gha-script-injection')).not.toContain('critical');
  });
  it('schedule + push with pull_request payload text is not critical', async () => {
    const f = await scanFiles(wf('  schedule:\n    - cron: "0 3 * * *"\n  push:\n    branches: [main]', 'echo "${{ github.event.pull_request.title }}"'));
    expect(sev(f, 'gha-script-injection')).not.toContain('critical');
  });
  it('workflow_dispatch input stays a warning', async () => {
    const f = await scanFiles(wf('  workflow_dispatch:\n    inputs:\n      note:\n        type: string', 'echo "${{ inputs.note }}"'));
    const s = sev(f, 'gha-script-injection');
    expect(s.length).toBeGreaterThan(0);
    expect(s).not.toContain('critical');
  });
  it('still critical: pull_request title in run', async () => {
    const f = await scanFiles(wf('  pull_request:', 'echo "${{ github.event.pull_request.title }}"'));
    expect(sev(f, 'gha-script-injection')).toContain('critical');
  });
  it('still critical: issue_comment body in run', async () => {
    const f = await scanFiles(wf('  issue_comment:\n    types: [created]', 'echo "${{ github.event.comment.body }}"'));
    expect(sev(f, 'gha-script-injection')).toContain('critical');
  });
  it('still critical: pull_request_target head_ref in run', async () => {
    const f = await scanFiles(wf('  pull_request_target:', 'git checkout "${{ github.head_ref }}"'));
    expect(sev(f, 'gha-script-injection')).toContain('critical');
  });
  it('still critical: push commit message', async () => {
    const f = await scanFiles(wf('  push:', 'echo "${{ github.event.head_commit.message }}"'));
    expect(sev(f, 'gha-script-injection')).toContain('critical');
  });
});

describe('w1o: workflow_run checkout guarded by a same-repository check', () => {
  const body = (guard: string): Record<string, string> => ({
    '.github/workflows/fix.yml': `name: fix\non:\n  workflow_run:\n    workflows: [CI]\n    types: [completed]\njobs:\n  fix:\n    if: >-\n      github.event.workflow_run.conclusion == 'failure'${guard}\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: \${{ github.event.workflow_run.head_branch }}\n`,
  });
  it('is not critical with a fork check', async () => {
    const f = await scanFiles(body(' &&\n      github.event.workflow_run.head_repository.full_name == github.repository'));
    expect(sev(f, 'gha-pull-request-target-checkout')).not.toContain('critical');
    expect(sev(f, 'gha-pull-request-target-checkout').length).toBe(1);
  });
  it('is critical without the check', async () => {
    const f = await scanFiles(body(''));
    expect(sev(f, 'gha-pull-request-target-checkout')).toContain('critical');
  });
  it('pull_request_target checkout of the PR head stays critical even with the text present', async () => {
    const f = await scanFiles({
      '.github/workflows/p.yml': `name: p\non:\n  pull_request_target:\njobs:\n  b:\n    if: github.event.workflow_run.head_repository.full_name == github.repository\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n`,
    });
    expect(sev(f, 'gha-pull-request-target-checkout')).toContain('critical');
  });
});
