import { workflowFindings } from '../src/analysis/supplychain/workflowRules';
import { supplychainChecks } from '../src/analysis/checks/supplychain';

const find = (src: string, rule: string, path = '.github/workflows/ci.yml') => workflowFindings(path, src).filter((f) => f.rule === rule);
const SHA = 'a'.repeat(40);

describe('gha-pull-request-target-checkout', () => {
  const wf = (ref: string, on = 'pull_request_target') => `name: ci
on:
  ${on}:
    types: [opened]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${SHA}
        with:
          ref: ${ref}
      - run: npm test
`;
  it.each([
    ['${{ github.event.pull_request.head.sha }}'],
    ['${{ github.event.pull_request.head.ref }}'],
    ['${{ github.head_ref }}'],
    ['refs/pull/${{ github.event.number }}/merge'],
  ])('flags checkout of the PR head (%s)', (ref) => {
    const f = find(wf(ref), 'gha-pull-request-target-checkout');
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ severity: 'critical', cwe: 'CWE-829', line: 13 });
  });
  it('flags workflow_run checkout of the triggering head', () => {
    expect(find(wf('${{ github.event.workflow_run.head_sha }}', 'workflow_run'), 'gha-pull-request-target-checkout')).toHaveLength(1);
  });
  it('flags the inline trigger forms', () => {
    const src = `on: [push, pull_request_target]\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with: {}\n`;
    expect(find(src, 'gha-pull-request-target-checkout')).toHaveLength(0);
    const src2 = `on: pull_request_target\npermissions: read-all\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n`;
    expect(find(src2, 'gha-pull-request-target-checkout')).toHaveLength(1);
  });
  it('does not flag base checkout, pull_request trigger, or a different action', () => {
    const noRef = `on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo hi\n`;
    expect(find(noRef, 'gha-pull-request-target-checkout')).toHaveLength(0);
    expect(find(wf('${{ github.event.pull_request.head.sha }}', 'pull_request'), 'gha-pull-request-target-checkout')).toHaveLength(0);
    expect(find(wf('${{ github.event.repository.default_branch }}'), 'gha-pull-request-target-checkout')).toHaveLength(0);
    const other = wf('${{ github.event.pull_request.head.sha }}').replace('actions/checkout', 'actions/cache');
    expect(find(other, 'gha-pull-request-target-checkout')).toHaveLength(0);
  });
});

describe('gha-secrets-in-pr-workflow', () => {
  const src = (checkout: boolean) => `on: pull_request_target
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@${SHA}
${checkout ? '        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n' : ''}      - run: ./deploy.sh
        env:
          TOKEN: \${{ secrets.DEPLOY_TOKEN }}
`;
  it('warns when a PR-code job uses secrets', () => {
    const f = find(src(true), 'gha-secrets-in-pr-workflow');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('warning');
    expect(f[0]!.title).toContain('DEPLOY_TOKEN');
  });
  it('is silent without a PR-head checkout, and ignores GITHUB_TOKEN', () => {
    expect(find(src(false), 'gha-secrets-in-pr-workflow')).toHaveLength(0);
    expect(find(src(true).replace('DEPLOY_TOKEN', 'GITHUB_TOKEN'), 'gha-secrets-in-pr-workflow')).toHaveLength(0);
  });
});

describe('gha-script-injection', () => {
  const run = (script: string, on = 'issues') => `on: ${on}\npermissions: read-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - name: x\n        run: ${script}\n`;
  const block = (body: string, on = 'issues') => `on: ${on}\npermissions: read-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - name: x\n        run: |\n          set -e\n          ${body}\n`;
  it.each([
    ['${{ github.event.issue.title }}'],
    ['${{ github.event.issue.body }}'],
    ['${{ github.event.pull_request.title }}'],
    ['${{ github.event.pull_request.head.ref }}'],
    ['${{ github.event.comment.body }}'],
    ['${{ github.event.review.body }}'],
    ['${{ github.head_ref }}'],
    ['${{ github.event.commits[0].message }}'],
  ])('flags %s inside run', (expr) => {
    const f = find(run(`echo "${expr}"`), 'gha-script-injection');
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ severity: 'critical', cwe: 'CWE-94', line: 8 });
  });
  it('reports the right line in a block script', () => {
    const f = find(block('echo "${{ github.event.issue.title }}"'), 'gha-script-injection');
    expect(f).toHaveLength(1);
    expect(f[0]!.line).toBe(10);
  });
  it('is safe when passed through env and used as a quoted variable', () => {
    const src = `on: issues\npermissions: read-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - name: x\n        env:\n          TITLE: \${{ github.event.issue.title }}\n        run: echo "$TITLE"\n`;
    expect(find(src, 'gha-script-injection')).toHaveLength(0);
  });
  it('does not flag trusted contexts or expressions outside run', () => {
    expect(find(run('echo "${{ github.sha }} ${{ github.event.pull_request.number }} ${{ github.actor }}"'), 'gha-script-injection')).toHaveLength(0);
    const ifOnly = `on: issues\npermissions: read-all\njobs:\n  a:\n    if: contains(github.event.issue.title, 'x')\n    steps:\n      - name: \${{ github.event.issue.title }}\n        run: echo ok\n`;
    expect(find(ifOnly, 'gha-script-injection')).toHaveLength(0);
  });
  it('treats workflow_dispatch inputs as a warning, only for that trigger', () => {
    const f = find(run('echo "${{ inputs.name }}"', '[workflow_dispatch]'), 'gha-script-injection');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('warning');
    expect(find(run('echo "${{ inputs.name }}"', 'push'), 'gha-script-injection')).toHaveLength(0);
  });
});

describe('gha-unpinned-action', () => {
  const src = (uses: string) => `on: push\npermissions: read-all\njobs:\n  a:\n    steps:\n      - uses: ${uses}\n`;
  it('warns for third-party tags and branches in a workflow that holds secrets or write access', () => {
    const withSecret = (u: string) => `on: push\njobs:\n  a:\n    steps:\n      - uses: ${u}\n        with:\n          token: \${{ secrets.DEPLOY_TOKEN }}\n`;
    const withWrite = (u: string) => `on: push\npermissions:\n  contents: write\njobs:\n  a:\n    steps:\n      - uses: ${u}\n`;
    for (const u of ['someorg/deploy@v1', 'someorg/deploy@main', 'someorg/deploy/sub@v2.3']) {
      for (const text of [withSecret(u), withWrite(u)]) {
        const f = find(text, 'gha-unpinned-action');
        expect(f).toHaveLength(1);
        expect(f[0]!.severity).toBe('warning');
      }
    }
  });
  it('is info for third-party tags in a read-only workflow without secrets (GITHUB_TOKEN does not count)', () => {
    for (const u of ['someorg/deploy@v1', 'someorg/deploy@main']) {
      expect(find(src(u), 'gha-unpinned-action')[0]!.severity).toBe('info');
    }
    const ghToken = `on: push\njobs:\n  a:\n    steps:\n      - uses: someorg/x@v1\n        with:\n          token: \${{ secrets.GITHUB_TOKEN }}\n`;
    expect(find(ghToken, 'gha-unpinned-action')[0]!.severity).toBe('info');
  });
  it('is info for actions/* and github/*', () => {
    expect(find(src('actions/checkout@v4'), 'gha-unpinned-action')[0]!.severity).toBe('info');
    expect(find(src('github/codeql-action/init@v3'), 'gha-unpinned-action')[0]!.severity).toBe('info');
  });
  it('accepts SHAs, local actions and docker digests', () => {
    expect(find(src(`someorg/deploy@${SHA} # v1`), 'gha-unpinned-action')).toHaveLength(0);
    expect(find(src('./.github/actions/mine'), 'gha-unpinned-action')).toHaveLength(0);
    expect(find(src('docker://alpine@sha256:' + 'b'.repeat(64)), 'gha-unpinned-action')).toHaveLength(0);
  });
});

describe('gha-excessive-permissions', () => {
  it('warns on write-all (workflow and job level)', () => {
    expect(find(`on: push\npermissions: write-all\njobs:\n  a:\n    steps:\n      - run: x\n`, 'gha-excessive-permissions')[0]!.severity).toBe('warning');
    expect(find(`on: push\npermissions:\n  contents: read\njobs:\n  a:\n    permissions: write-all\n    steps:\n      - run: x\n`, 'gha-excessive-permissions')).toHaveLength(1);
  });
  it('warns on a missing block for privileged triggers, info otherwise', () => {
    expect(find(`on:\n  pull_request_target:\njobs:\n  a:\n    steps:\n      - run: x\n`, 'gha-excessive-permissions')[0]!.severity).toBe('warning');
    expect(find(`on: push\njobs:\n  a:\n    steps:\n      - run: x\n`, 'gha-excessive-permissions')[0]!.severity).toBe('info');
  });
  it('is silent with a workflow-level or all-jobs permissions block', () => {
    expect(find(`on: push\npermissions:\n  contents: read\njobs:\n  a:\n    steps:\n      - run: x\n`, 'gha-excessive-permissions')).toHaveLength(0);
    expect(find(`on: push\njobs:\n  a:\n    permissions:\n      contents: read\n    steps:\n      - run: x\n`, 'gha-excessive-permissions')).toHaveLength(0);
    expect(find(`on: push\npermissions: {}\njobs:\n  a:\n    steps:\n      - run: x\n`, 'gha-excessive-permissions')).toHaveLength(0);
  });
});

describe('registration', () => {
  it('applies only to workflow files and tolerates garbage', () => {
    const c = supplychainChecks.fileChecks.find((x) => x.id === 'supplychain/github-actions')!;
    expect(c.appliesTo('.github/workflows/ci.yaml')).toBe(true);
    expect(c.appliesTo('docker-compose.yml')).toBe(false);
    expect(workflowFindings('.github/workflows/x.yml', ':\n\t- [\njobs:')).toEqual([]);
  });
});
