import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { runEngines } from '../src/adapters';
import { parseTrivy, trivyAdapter, TRIVY_FS_ARGS } from '../src/adapters/trivy';
import { parseCheckov, checkovAdapter } from '../src/adapters/checkov';

const cov = () => ({ checked: [] as string[], skipped: [] as string[], errors: [] as string[] });
let tmp: string, bin: string, proj: string, oldPath: string | undefined;

/** Fake executable that prints `stdout` (or per-subcommand output) and records argv. Sh on POSIX, .cmd shim on Windows. */
function fake(name: string, stdout: string, code = 0): void {
  const js = path.join(bin, `${name}.fake.js`);
  fs.writeFileSync(js, `const fs = require('fs');
const a = process.argv.slice(2);
if (a[0] === '--version') { console.log('9.9.9'); process.exit(0); }
fs.appendFileSync(${JSON.stringify(path.join(bin, `${name}.args`))}, a.join(' ') + '\\n');
process.stdout.write(${JSON.stringify(stdout)} + '\\n');
process.exit(${code});
`);
  if (process.platform === 'win32') fs.writeFileSync(path.join(bin, `${name}.cmd`), `@"${process.execPath}" "${js}" %*\r\n`);
  else fs.writeFileSync(path.join(bin, name), `#!/bin/sh\nexec "${process.execPath}" "${js}" "$@"\n`, { mode: 0o755 });
}

beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-iac-'));
  bin = path.join(tmp, 'bin'); proj = path.join(tmp, 'proj');
  fs.mkdirSync(bin); fs.mkdirSync(proj);
  oldPath = process.env.PATH;
  process.env.PATH = process.platform === 'win32' ? `${bin}${path.delimiter}${oldPath}` : `${bin}:/usr/bin:/bin`;
});
afterEach(() => { process.env.PATH = oldPath; fs.rmSync(tmp, { recursive: true, force: true }); });

const opts = { offline: true, timeoutMs: 20000 };

const TRIVY = JSON.stringify({
  SchemaVersion: 2,
  Results: [
    { Target: 'Dockerfile', Class: 'config', Type: 'dockerfile', MisconfSummary: { Successes: 20, Failures: 2 }, Misconfigurations: [
      { Type: 'Dockerfile Security Check', ID: 'DS002', AVDID: 'AVD-DS-0002', Title: 'Image user should not be root', Description: 'Running as root is risky.', Message: 'Specify at least 1 USER command', Resolution: 'Add USER <non root user name> line', Severity: 'HIGH', PrimaryURL: 'https://avd.aquasec.com/misconfig/ds002', Status: 'FAIL', CauseMetadata: { StartLine: 1, EndLine: 3 } },
      { ID: 'DS026', Title: 'No HEALTHCHECK defined', Severity: 'LOW', Status: 'FAIL', CauseMetadata: {} },
      { ID: 'DS999', Title: 'Passed one', Severity: 'HIGH', Status: 'PASS' },
    ] },
    { Target: 'infra/main.tf', Class: 'config', Type: 'terraform', Misconfigurations: [
      { ID: 'AVD-AWS-0107', Title: 'Security group allows ingress from public internet', Severity: 'CRITICAL', Status: 'FAIL', CauseMetadata: { StartLine: 7, Resource: 'aws_security_group.web' } },
    ] },
    { Target: '../outside/Dockerfile', Misconfigurations: [{ ID: 'DS002', Title: 'escape', Severity: 'HIGH', Status: 'FAIL' }] },
  ],
});

const CHECKOV = JSON.stringify([
  { check_type: 'dockerfile', results: { failed_checks: [
    { check_id: 'CKV_DOCKER_2', check_name: 'Ensure that HEALTHCHECK instructions have been added to container images', file_path: '/Dockerfile', file_line_range: [1, 4], resource: '/Dockerfile.', guideline: 'https://docs.prismacloud.io/x', severity: null },
    { check_id: 'CKV_DOCKER_3', check_name: 'Ensure that a user for the container has been created', file_path: '/Dockerfile', file_line_range: [1, 4], resource: '/Dockerfile.' },
    { check_id: 'CKV_X', check_name: 'outside', file_path: '/../../etc/passwd', file_line_range: [1, 1] },
  ] }, summary: { passed: 5, failed: 3 } },
  { check_type: 'terraform', results: { failed_checks: [{ check_id: 'CKV_AWS_24', check_name: 'No SSH from 0.0.0.0/0', file_path: '/infra/main.tf', file_line_range: [10, 20], resource: 'aws_security_group.web' }] }, summary: { passed: 1, failed: 1 } },
]);

describe('trivy parsing', () => {
  it('maps failed misconfigurations, keeps the Trivy id in title and dedupeKey, drops PASS and outside paths', () => {
    const c = cov();
    const f = parseTrivy(TRIVY, proj, c)!;
    expect(f).toHaveLength(3);
    expect(f[0]).toMatchObject({ rule: 'iac-misconfiguration', source: 'engine:trivy', file: 'Dockerfile', line: 1, severity: 'warning', category: 'security' });
    expect(f[0]!.title).toContain('DS002');
    expect(f[0]!.dedupeKey).toContain('DS002');
    expect(f[0]!.recommendation).toBe('Add USER <non root user name> line');
    expect(f[1]).toMatchObject({ severity: 'info', line: undefined });
    expect(f[2]).toMatchObject({ severity: 'critical', file: 'infra/main.tf', line: 7 });
    expect(c.checked).toEqual(['Dockerfile', 'infra/main.tf']);
  });
  it('accepts a clean report and rejects non-Trivy output', () => {
    expect(parseTrivy('{"SchemaVersion":2}', proj, cov())).toEqual([]);
    expect(parseTrivy('not json', proj, cov())).toBeUndefined();
    expect(parseTrivy('[]', proj, cov())).toBeUndefined();
  });
});

describe('checkov parsing', () => {
  it('maps failed checks across frameworks and strips the leading slash', () => {
    const c = cov();
    const f = parseCheckov(CHECKOV, proj, c)!;
    expect(f.map((x) => `${x.file}:${x.line}`)).toEqual(['Dockerfile:1', 'Dockerfile:1', 'infra/main.tf:10']);
    expect(f[0]).toMatchObject({ rule: 'iac-misconfiguration', source: 'engine:checkov', severity: 'warning' });
    expect(f[0]!.title).toContain('CKV_DOCKER_2');
    expect(f[2]!.dedupeKey).toContain('CKV_AWS_24');
    expect(f.some((x) => /passwd/.test(x.file ?? ''))).toBe(false);
  });
  it('accepts a single-object report and an empty run; rejects garbage', () => {
    expect(parseCheckov(JSON.stringify({ check_type: 'dockerfile', results: { failed_checks: [] }, summary: { passed: 3, failed: 0 } }), proj, cov())).toEqual([]);
    expect(parseCheckov('[]', proj, cov())).toEqual([]);
    expect(parseCheckov('Traceback...', proj, cov())).toBeUndefined();
    expect(parseCheckov('{"foo":1}', proj, cov())).toBeUndefined();
  });
});

describe('trivy / checkov adapters with fake binaries', () => {
  it('runs the documented argv and returns findings with coverage', async () => {
    fake('trivy', TRIVY);
    const r = await trivyAdapter.run(proj, opts);
    expect(r.coverage.errors).toEqual([]);
    expect(r.findings).toHaveLength(3);
    const args = fs.readFileSync(path.join(bin, 'trivy.args'), 'utf8').trim().split('\n');
    expect(args).toEqual([TRIVY_FS_ARGS.join(' ')]);
    expect(args[0]).toContain('--scanners misconfig');
    expect(r.summary).toContain('3 misconfiguration');
  });
  it('falls back to `trivy config` when fs output is not a report', async () => {
    const js = path.join(bin, 'trivy.fake.js');
    fake('trivy', 'unknown flag');
    fs.writeFileSync(js, `const fs=require('fs');const a=process.argv.slice(2);if(a[0]==='--version'){console.log('0.40.0');process.exit(0);}
fs.appendFileSync(${JSON.stringify(path.join(bin, 'trivy.args'))}, a[0]+'\\n');
process.stdout.write(a[0]==='config'?${JSON.stringify(TRIVY)}:'FATAL unknown flag --scanners');process.exit(a[0]==='config'?0:1);\n`);
    const r = await trivyAdapter.run(proj, opts);
    expect(r.findings).toHaveLength(3);
    expect(fs.readFileSync(path.join(bin, 'trivy.args'), 'utf8').trim().split('\n')).toEqual(['fs', 'config']);
  });
  it('treats checkov exit code 1 (failed checks) as a normal run', async () => {
    fake('checkov', CHECKOV, 1);
    const r = await checkovAdapter.run(proj, opts);
    expect(r.coverage.errors).toEqual([]);
    expect(r.findings).toHaveLength(3);
    expect(fs.readFileSync(path.join(bin, 'checkov.args'), 'utf8')).toContain('-d . -o json --quiet --compact');
  });
  it('reports unparseable output as an error, never a clean pass', async () => {
    fake('checkov', 'boom', 2);
    const r = await checkovAdapter.run(proj, opts);
    expect(r.findings).toEqual([]);
    expect(r.coverage.errors).toHaveLength(1);
  });
  it('runs only when named, and a missing binary is reported with an error', async () => {
    fake('trivy', TRIVY);
    const auto = await runEngines(proj, { offline: true });
    expect(auto.runs.some((x) => x.id === 'trivy' || x.id === 'checkov')).toBe(false);
    const named = await runEngines(proj, { engines: 'trivy,checkov', offline: true });
    const t = named.runs.find((x) => x.id === 'trivy')!;
    expect(t.status).toBe('ran');
    expect(t.findings).toBe(3);
    const c = named.runs.find((x) => x.id === 'checkov')!;
    expect(c.status).toBe('error');
    expect(c.reason).toContain('not installed');
  });
  it('the adapter itself carries an install hint when the binary vanishes', async () => {
    const r = await checkovAdapter.run(proj, opts);
    expect(r.coverage.errors[0]).toContain('pipx install checkov');
    expect((await trivyAdapter.run(proj, opts)).coverage.errors[0]).toContain('trivy.dev');
  });
});

describe('missing opt-in IaC engine named in --engines', () => {
  it('reports the install hint, not a bare "not installed"', async () => {
    const { runEngines } = await import('../src/adapters');
    const { trivyAdapter } = await import('../src/adapters/trivy');
    const fake = { ...trivyAdapter, detect: async () => ({ installed: false }) } as typeof trivyAdapter;
    const proj = require('fs').mkdtempSync(require('path').join(require('os').tmpdir(), 'dr-iac-'));
    const r = await runEngines(proj, { engines: 'trivy' }, [fake]);
    expect(JSON.stringify(r.runs)).toContain('trivy.dev');
  });
});
