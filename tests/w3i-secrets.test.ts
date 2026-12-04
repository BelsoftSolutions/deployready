import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { scanFiles, byRule } from './w2-helpers';
import { scanGitHistory } from '../src/secrets/history';
import { verifySecretLine } from '../src/secrets/verifiedShape';

// These tests spawn git repeatedly; Windows runners are slow.
jest.setTimeout(60000);

// Provider-shaped values are built at run time so no key-shaped literal sits in the repository.
const P = {
  stripe: 'sk_' + 'live_' + 'aB3dE5gH7jK9mN2pR4tV6xZ8cF',
  ant: 'sk-' + 'ant-' + 'api03-' + 'Qw3Er5Ty7Ui9Op1As2Df4Gh6Jk8Lz0Xc' + 'Mn4Bv6Cx8Zq1Wa3Se5Dr7Ft9Gy2Hu4Ji6Ko8Lp0Aa1Bb3Cc5Dd7Ee9Ff',
  aws: 'AK' + 'IA' + 'Q7W2E9R4T6Y1U3I5',
  awsDoc: 'AK' + 'IA' + 'IOSFODNN7' + 'EXAMPLE',
  awsDocSecret: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCY' + 'EXAMPLEKEY',
  gh: 'gh' + 'p_' + 'aB3dE5gH7jK9mN2pR4tV6xZ8cF1hJ3lN5pQ7',
  slack: 'xo' + 'xb-' + '2948175036481-8310462957304-' + 'aB3dE5gH7jK9mN2pR4tV6xZ8',
  google: 'AI' + 'za' + 'SyD4k9Zq2Xv7Lm3Np8Rt5Wy1Bc6Hf0Jg2Ae',
};
const b64 = (o: object): string => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (payload: object): string => ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', b64(payload), 'aB3dE5gH7jK9mN2pR4tV6xZ8cF1hJ3lN5pQ7sT9uV'].join('.');

async function sevs(files: Record<string, string>): Promise<string[]> {
  return byRule(await scanFiles(files), 'hardcoded-secret').map((f) => `${f.file}:${f.severity}`);
}

describe('w3i hardcoded-secret: critical needs a verified shape', () => {
  it.each([
    ['stripe live key', `const k = '${P.stripe}';`],
    ['anthropic key', `const k = '${P.ant}';`],
    ['aws access key id', `const id = '${P.aws}';`],
    ['github token', `const t = '${P.gh}';`],
    ['slack bot token', `const t = '${P.slack}';`],
    ['supabase service-role jwt', `const k = '${jwt({ role: 'service_role', iss: 'supabase', ref: 'abcdefghij' })}';`],
    ['connection string with a real password', "const u = 'postgresql://app:Zq8vK2mXr9TpLw4Hn7Bc@db.acme-prod.net:5432/app';"],
  ])('stays critical: %s', async (_n, line) => {
    expect(await sevs({ 'src/config.js': line + '\n' })).toEqual(['src/config.js:critical']);
  });

  it('a private key with a body is critical, a header with no body is not', async () => {
    const body = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj';
    expect(await sevs({ 'secrets/server.pem': `-----BEGIN PRIVATE KEY-----\n${body}\n${body}\n-----END PRIVATE KEY-----\n` })).toEqual(['secrets/server.pem:critical']);
    expect(await sevs({ 'src/p.js': `const pem = "-----BEGIN PRIVATE KEY-----\\n${body}${body}\\n-----END PRIVATE KEY-----";\n` })).toEqual(['src/p.js:critical']);
    expect((await sevs({ 'secrets/server.pem': '-----BEGIN PRIVATE KEY-----\n' })).filter((x) => x.endsWith(':critical'))).toEqual([]);
    expect((await sevs({ 'secrets/server.pem': '-----BEGIN PRIVATE KEY-----\nYOUR_PRIVATE_KEY_HERE\n-----END PRIVATE KEY-----\n' })).filter((x) => x.endsWith(':critical'))).toEqual([]);
  });

  it('documented example values are never critical', async () => {
    const f = await sevs({ 'src/aws.js': `// usage: new S3({ accessKeyId: '${P.awsDoc}', secretAccessKey: '${P.awsDocSecret}' })\n` });
    expect(f.filter((x) => x.endsWith(':critical'))).toEqual([]);
    expect((await sevs({ 'src/k.js': "const k = 'sk-...';\nconst j = 'sk-ant-xxxxxxxxxxxxxxxxxxxxxxxxxxxx';\nconst g = 'AKIAXXXXXXXXXXXXXXXX';\n" })).filter((x) => x.endsWith(':critical'))).toEqual([]);
  });

  it('a JWT that is not a service-role key is a warning, not critical', async () => {
    const f = await sevs({ 'src/t.js': `const sample = '${jwt({ sub: 'user-1', name: 'Sample', iat: 1516239022, exp: 4102444800 })}';\n` });
    expect(f.filter((x) => x.endsWith(':critical'))).toEqual([]);
  });

  it('a placeholder or weak connection string password is not critical', async () => {
    for (const url of ['postgresql://user:password@db.acme-prod.net:5432/app', 'postgresql://app:YOUR_PASSWORD@db.acme-prod.net:5432/app', 'postgresql://app:Zq8vK2mXr9TpLw4Hn7Bc@example.com:5432/app', 'mongodb://admin:changeme@mongo.acme-prod.net/app']) {
      expect((await sevs({ 'src/c.js': `const u = '${url}';\n` })).filter((x) => x.endsWith(':critical'))).toEqual([]);
    }
  });

  it('a key-looking slug or path segment is not a key', async () => {
    const slug = 'https://blog.acme-prod.net/posts/sk-learn-pipelines-for-every-day-data-work-2024';
    const f = await sevs({ 'data/pages.csv': `title,url\nPipelines,${slug}\n`, 'src/links.js': `const u = '${slug}';\n` });
    expect(f.filter((x) => x.endsWith(':critical'))).toEqual([]);
  });

  it.each(['tests/keys.test.js', 'test/fixtures/keys.js', 'src/__mocks__/keys.js', 'cypress/e2e/keys.spec.js', 'scripts/seed/keys.js', 'src/demo/keys.js', 'docs/setup.js', 'examples/keys.js'])('not critical in %s', async (file) => {
    const f = await sevs({ [file]: `const k = '${P.stripe}';\nconst a = '${P.aws}';\n` });
    expect(f.filter((x) => x.endsWith(':critical'))).toEqual([]);
  });

  it('a security / scanner tool keeps sample secrets in fixtures at info', async () => {
    const files = {
      'package.json': JSON.stringify({ name: 'leak-scanner', description: 'A secret detection tool' }),
      'lib/redact-fixture.js': `module.exports = ['${P.stripe}', '${P.aws}'];\n`,
      'contract/screen-cases.json': JSON.stringify({ cases: [jwt({ role: 'service_role' })] }),
      'src/config.js': `const k = '${P.stripe}';\n`,
    };
    const f = byRule(await scanFiles(files), 'hardcoded-secret');
    expect(f.filter((x) => x.file !== 'src/config.js').every((x) => x.severity === 'info')).toBe(true);
    expect(f.find((x) => x.file === 'src/config.js')?.severity).toBe('critical');
  });

  it('a Firebase web key in a deploy config is not critical', async () => {
    const f = await sevs({ 'render.yaml': `services:\n  - envVars:\n      - key: VITE_FIREBASE_API_KEY\n        value: ${P.google}\n` });
    expect(f.filter((x) => x.endsWith(':critical'))).toEqual([]);
  });

  it('verifySecretLine reports the reason', () => {
    expect(verifySecretLine('a.js', [`k = '${P.awsDoc}'`], 0)).toMatchObject({ hadHigh: true, verified: false });
    expect(verifySecretLine('a.js', ["const x = 1;"], 0)).toMatchObject({ hadHigh: false });
  });
});

const git = (cwd: string, ...args: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], { cwd, stdio: 'ignore' });
const mk = () => fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w3i-'));
const write = (d: string, f: string, c: string) => {
  fs.mkdirSync(path.dirname(path.join(d, f)), { recursive: true });
  fs.writeFileSync(path.join(d, f), c);
};

async function historyOf(commits: Array<Record<string, string | null>>): Promise<Array<[string, string]>> {
  const d = mk();
  git(d, 'init', '-q');
  for (const c of commits) {
    for (const [f, content] of Object.entries(c)) {
      if (content === null) fs.rmSync(path.join(d, f), { force: true });
      else write(d, f, content);
    }
    git(d, 'add', '-A');
    git(d, 'commit', '-qm', 'c');
  }
  const r = await scanGitHistory(d);
  fs.rmSync(d, { recursive: true, force: true });
  return r.findings.filter((x) => x.rule === 'secret-in-git-history').map((x) => [x.severity, x.file ?? ''] as [string, string]);
}

describe('w3i secret-in-git-history: verified shape, removed values only', () => {
  it('a verified value removed in a later commit is critical', async () => {
    expect(await historyOf([{ 'src/a.js': `const k = '${P.stripe}';\n` }, { 'src/a.js': 'const k = process.env.K;\n' }])).toEqual([['critical', 'src/a.js']]);
  });
  it('a value still in HEAD is the working-tree rule, even when it moved to another file', async () => {
    expect(await historyOf([{ 'src/a.js': `const k = '${P.stripe}';\n` }])).toEqual([]);
    expect(await historyOf([{ 'src/a.js': `const k = '${P.stripe}';\n` }, { 'src/a.js': null, 'src/b.js': `export const key = '${P.stripe}';\n` }])).toEqual([]);
  });
  it('documented examples, placeholders and slugs are not reported', async () => {
    expect(await historyOf([{ 'src/a.js': `const id = '${P.awsDoc}'; const s = '${P.awsDocSecret}';\n` }, { 'src/a.js': 'const x = 1;\n' }])).toEqual([]);
    expect(await historyOf([{ 'src/a.js': "const u = 'postgresql://app:YOUR_PASSWORD@db.acme-prod.net/app';\n" }, { 'src/a.js': 'x\n' }])).toEqual([]);
    expect(await historyOf([{ 'data/crawl.csv': 'url\nhttps://blog.acme-prod.net/posts/sk-learn-pipelines-for-every-day-data-work-2024\n' }, { 'data/crawl.csv': 'url\n' }])).toEqual([]);
  });
  it('public-by-design keys (Firebase web config, Stripe publishable, Supabase anon) are not reported', async () => {
    const anon = jwt({ role: 'anon', iss: 'supabase' });
    const pk = 'pk_' + 'live_' + 'aB3dE5gH7jK9mN2pR4tV6xZ8cF';
    const cfg = `export const firebaseConfig = { apiKey: '${P.google}', authDomain: 'acme.firebaseapp.com', projectId: 'acme' };\nconst a = '${anon}'; const p = '${pk}';\n`;
    expect(await historyOf([{ 'src/firebase.js': cfg }, { 'src/firebase.js': 'export {};\n' }])).toEqual([]);
  });
  it('test, fixture, seed and docs paths are skipped', async () => {
    for (const f of ['tests/k.js', 'fixtures/k.js', 'docs/k.js', 'db/seeds/k.js', 'src/mocks/k.js']) {
      expect(await historyOf([{ [f]: `const k = '${P.stripe}';\n` }, { [f]: 'x\n' }])).toEqual([]);
    }
  });
  it('a removed private-key header with no body is not reported, with a body it is', async () => {
    expect(await historyOf([{ 'k.pem': '-----BEGIN PRIVATE KEY-----\nYOUR_KEY_HERE\n-----END PRIVATE KEY-----\n' }, { 'k.pem': 'x\n' }])).toEqual([]);
    const body = 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj';
    expect(await historyOf([{ 'k.pem': `-----BEGIN PRIVATE KEY-----\n${body}\n${body}\n-----END PRIVATE KEY-----\n` }, { 'k.pem': 'x\n' }])).toEqual([['critical', 'k.pem']]);
  });
});
