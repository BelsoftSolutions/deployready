import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { execFileSync } from 'child_process';
import { xssReflectedJs, xssReflectedPython } from '../src/analysis/leaks/xssReflected';
import { secretPrefixLeakJs } from '../src/analysis/leaks/secretPrefixLeak';
import { classifyEnvSecrets } from '../src/secrets/secretTypes';
import { scanGitHistory, HistoryParser } from '../src/secrets/history';
import { detectSecrets } from '../src/secrets/detect';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

const xss = (s: string) => xssReflectedJs('server.js', s).map((f) => f.severity);

describe('reflected XSS (static)', () => {
  it('flags concatenation and templates into res.send/res.write', () => {
    expect(xss('app.get("/s", (req, res) => res.send("<p>" + req.query.q + "</p>"));')).toEqual(['critical']);
    expect(xss('app.get("/s", (req, res) => { const n = req.params.name; res.write(`<h1>${n}</h1>`); res.end(); });')).toEqual(['critical']);
    expect(xss('app.get("/s", (req, res) => res.send(req.query.q));')).toEqual(['warning']);
    expect(xss('export async function GET(request) { const q = request.nextUrl.searchParams.get("q"); return new Response("<p>" + q, { headers: { "Content-Type": "text/html" } }); }')).toEqual(['critical']);
  });
  it('flags Flask f-strings', () => {
    const src = 'from flask import request\n@app.route("/s")\ndef s():\n    q = request.args.get("q")\n    return f"<p>{q}</p>"\n';
    expect(xssReflectedPython('app.py', src, src.split('\n')).length).toBe(1);
  });
  it('stays quiet on escaped, JSON, text/plain, static and className construction', () => {
    expect(xss('app.get("/s", (req, res) => res.send("<p>" + escapeHtml(req.query.q) + "</p>"));')).toEqual([]);
    expect(xss('app.get("/s", (req, res) => res.send("<p>" + req.query.q.replace(/</g, "&lt;") + "</p>"));')).toEqual([]);
    expect(xss('app.get("/s", (req, res) => { res.type("text/plain"); res.send("<p>" + req.query.q); });')).toEqual([]);
    expect(xss('app.get("/s", (req, res) => res.json({ q: req.query.q }));')).toEqual([]);
    expect(xss('app.get("/s", (req, res) => res.send("<p>hi</p>"));')).toEqual([]);
    expect(xss('app.post("/s", (req, res) => res.send(req.body));')).toEqual([]);
    expect(xss('const cls = `flex ${props.className}`; export const A = () => <div className={cls} />;')).toEqual([]);
  });
});

describe('secret-prefix-leak', () => {
  const leak = (s: string) => secretPrefixLeakJs('server.js', s).map((f) => f.severity);
  it('flags a prefix of an env secret in a response', () => {
    expect(leak('app.get("/d", (req, res) => { const s = process.env.CLOUD_CLIENT_SECRET; res.json({ s: s ? `${s.substring(0, 8)}...` : "MISSING" }); });')).toEqual(['critical']);
    expect(leak('app.get("/d", (req, res) => res.send(process.env.API_KEY.slice(0, 6)));')).toEqual(['critical']);
  });
  it('ignores non-secrets and non-responses', () => {
    expect(leak('app.get("/d", (req, res) => res.json({ b: process.env.GIT_SHA.substring(0, 7) }));')).toEqual([]);
    expect(leak('const s = process.env.API_KEY; console.log(s.slice(0, 4));')).toEqual([]);
    expect(leak('app.get("/d", (req, res) => res.json({ ok: Boolean(process.env.API_KEY) }));')).toEqual([]);
  });
});

const fake = (...p: string[]) => p.join('');
const OPENAI = fake('sk-', 'proj-', 'AbC1dEf2GhI3jKl4MnO5pQr6StU7vWx8');
const MONGO = fake('mongodb+srv://app:', 'Zq8xW2mP9vLk', '@cluster0.mongo-host.net/db');
const JWTS = fake('Xk29', 'sLmQ81pZ', 'vB7rT3nY');
const CLIENT = fake('abc8Q~', 'Zx9Lm2Pq8Rt5Vw1Yh4Nk7Bd3Gf6Jc0Sa');

describe('env secret types', () => {
  it('names types, not values', () => {
    const types = classifyEnvSecrets([`OPENAI_API_KEY=${OPENAI}`, `AZURE_CLIENT_SECRET=${CLIENT}`, `SMTP_PASSWORD=Hunter2xYz9Qw`, `DATABASE_URL=${MONGO}`, `JWT_SECRET=${JWTS}`].join('\n'));
    expect(types).toEqual(expect.arrayContaining(['openai_key', 'cloud_client_secret', 'smtp_password', 'mongodb_uri', 'jwt_secret']));
    expect(JSON.stringify(types)).not.toContain(OPENAI);
  });
  it('ignores publishable keys and placeholders', () => {
    expect(classifyEnvSecrets('NEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOi.eyJyb2xlIjoiYW5vbiJ9.abcdefghij\nNEXT_PUBLIC_STRIPE_KEY=pk_test_abcdefghijklmnop\nJWT_SECRET=changeme\nPORT=3000')).toEqual([]);
  });
});

const git = (cwd: string, ...a: string[]) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...a], { cwd, stdio: 'ignore' });
const mk = () => fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w2c-'));
const SECRETKEY = fake('sk_', 'live_', 'q9W8e7R6t5Y4u3I2o1P0aSdF');

describe('git history secrets', () => {
  it('reports a secret that only exists in an earlier commit, without its value', async () => {
    const d = mk();
    git(d, 'init', '-q');
    fs.writeFileSync(path.join(d, 'config.js'), `module.exports = { stripeKey: "${SECRETKEY}" };\n`);
    git(d, 'add', '.');
    git(d, 'commit', '-qm', 'add key');
    fs.writeFileSync(path.join(d, 'config.js'), 'module.exports = { stripeKey: process.env.STRIPE_KEY };\n');
    git(d, 'commit', '-qam', 'remove key');
    const r = await scanGitHistory(d);
    expect(r.state).toBe('scanned');
    const f = r.findings.filter((x) => x.rule === 'secret-in-git-history');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
    expect(f[0]!.evidence).toMatch(/commit [0-9a-f]{7,}.*config\.js.*stripe_key/);
    expect(JSON.stringify(r)).not.toContain(SECRETKEY);
    fs.rmSync(d, { recursive: true, force: true });
  });
  it('does not report a secret still in HEAD (the normal scan owns it) and honours the opt-out', async () => {
    const d = mk();
    git(d, 'init', '-q');
    fs.writeFileSync(path.join(d, 'config.js'), `module.exports = { stripeKey: "${SECRETKEY}" };\n`);
    git(d, 'add', '.');
    git(d, 'commit', '-qm', 'add key');
    expect((await scanGitHistory(d)).findings).toEqual([]);
    process.env.DEPLOYREADY_HISTORY = '0';
    try {
      expect((await scanGitHistory(d)).state).toBe('disabled');
    } finally {
      delete process.env.DEPLOYREADY_HISTORY;
    }
    fs.rmSync(d, { recursive: true, force: true });
  });
  it('says so when the repository has no history to scan', async () => {
    const d = mk();
    expect((await scanGitHistory(d)).state).toBe('no-git');
    fs.rmSync(d, { recursive: true, force: true });
  });
  it('parser skips test paths and dummy values', () => {
    const p = new HistoryParser();
    for (const l of ['\x01abc1234', '+++ b/tests/a.test.js', `+const k = "${SECRETKEY}";`, '+++ b/traces/app.json', `+  "apiKey": "${SECRETKEY}",`]) p.feed(l);
    expect(p.hits).toHaveLength(0);
  });
});

describe('cloud secret shape and committed env files', () => {
  it('Azure AD client secret shape is a high-confidence hit', () => {
    expect(detectSecrets(`const clientSecret = "${CLIENT}";`).some((h) => h.confidence === 'high')).toBe(true);
  });
  it('committed env with real secrets stays critical and lists types; publishable-only is not critical', async () => {
    const d = mk();
    git(d, 'init', '-q');
    fs.writeFileSync(path.join(d, '.env.backup'), `OPENAI_API_KEY=${OPENAI}\nJWT_SECRET=${JWTS}\n`);
    fs.writeFileSync(path.join(d, '.env.local'), `NEXT_PUBLIC_SUPABASE_URL=https://abc.supabase.co\nNEXT_PUBLIC_SUPABASE_ANON_KEY=eyJhbGciOi.eyJyb2xlIjoiYW5vbiJ9.abcdefghij\n`);
    git(d, 'add', '-f', '.');
    git(d, 'commit', '-qm', 'x');
    const f = (await VulnerabilityDetector.scan(d)).filter((x) => x.rule === 'env-not-ignored');
    const backup = f.find((x) => x.file === '.env.backup');
    const local = f.find((x) => x.file === '.env.local');
    expect(backup?.severity).toBe('critical');
    expect(backup?.description).toMatch(/openai_key/);
    expect(backup?.description).toMatch(/jwt_secret/);
    expect(JSON.stringify(f)).not.toContain(OPENAI);
    expect(local?.severity).not.toBe('critical');
    fs.rmSync(d, { recursive: true, force: true });
  });
});

describe('redaction end to end', () => {
  it('fake secrets (env file, history, prefix leak) never appear in json, markdown or sarif output', async () => {
    const { Orchestrator } = await import('../src/core/Orchestrator');
    const { toSarif } = await import('../src/ui/Sarif');
    const { ExportManager } = await import('../src/ui/ExportManager');
    const d = mk();
    git(d, 'init', '-q');
    fs.writeFileSync(path.join(d, '.env'), `OPENAI_API_KEY=${OPENAI}\nJWT_SECRET=${JWTS}\n`);
    fs.writeFileSync(path.join(d, 'old.js'), `module.exports = { k: "${SECRETKEY}" };\n`);
    git(d, 'add', '-f', '.');
    git(d, 'commit', '-qm', 'a');
    fs.writeFileSync(path.join(d, 'old.js'), 'module.exports = {};\n');
    fs.writeFileSync(path.join(d, 'server.js'), 'const express = require("express");\nconst app = express();\napp.get("/d", (req, res) => { const s = process.env.CLOUD_CLIENT_SECRET; res.json({ s: s.substring(0, 8) }); });\n');
    git(d, 'add', '-A');
    git(d, 'commit', '-qm', 'b');
    const report = await Orchestrator.analyze(d, { noAi: true, noDynamic: true, json: true, engines: { noDeps: true, offline: true } });
    const rules = report.findings.map((f) => f.rule);
    expect(rules).toEqual(expect.arrayContaining(['env-not-ignored', 'secret-in-git-history', 'secret-prefix-leak']));
    const md = await ExportManager.saveMarkdown(report, d);
    const all = JSON.stringify(report) + JSON.stringify(toSarif(report, '0.0.0')) + fs.readFileSync(md, 'utf8');
    for (const v of [OPENAI, JWTS, SECRETKEY]) expect(all).not.toContain(v);
    fs.rmSync(d, { recursive: true, force: true });
  });
});
