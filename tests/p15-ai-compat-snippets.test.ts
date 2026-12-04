import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';
import { ModelRouter } from '../src/ai/ModelRouter';
import { applyAiOverrides, chatCompletionsUrl, exportAiFlags, ollamaOrigin, resolveOpenAiKey } from '../src/ai/aiSettings';
import { collectSnippets, redactSnippetLine } from '../src/ai/snippets';
import { PromptBuilder, prioritizeFindings } from '../src/ai/PromptBuilder';
import { makeFinding } from '../src/utils/finding';
import type { AppConfig, Finding, ScanReport } from '../src/types';

const base: AppConfig = {
  model: 'claude', claudeApiKey: null, openaiApiKey: null, ollamaPort: 11999, ollamaModel: 'tiny',
  warnBeforeExternalSend: true, defaultPorts: [3000], probeCommonPaths: false,
};
const AI_JSON = JSON.stringify({ summary: 'Row level security is off on orders.', findings: [] });
const b64u = (o: object): string => Buffer.from(JSON.stringify(o)).toString('base64url');

// Fake secrets, assembled at runtime so no provider-shaped literal sits in the source.
const FAKE = {
  stripe: 'sk_' + 'live_' + 'Zq8Xw3Lm9Rt2Vb7Nc5Kd1Hp4',
  jwt: b64u({ alg: 'HS256', typ: 'JWT' }) + '.' + b64u({ sub: 'user-123', role: 'service_role' }) + '.' + 'sig' + 'Nature'.repeat(4),
  email: 'alice.example' + '@' + 'victim-corp.test',
  urlPass: 'Hunter2' + 'Pass' + 'word9',
  random: 'f3Kq9ZxL2mVb7TnC5wRd1HpY8sGj4EaU',
  hex: 'deadbeef'.repeat(5),
  aws: 'AKIA' + 'ABCDEFGHIJKLMNOP',
};

interface Captured { url: string; auth?: string; body: string }
function serve(reply: (url: string) => object = () => ({ choices: [{ message: { content: AI_JSON } }], message: { content: AI_JSON } })): Promise<{ origin: string; hits: Captured[]; close: () => Promise<void> }> {
  const hits: Captured[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      hits.push({ url: req.url ?? '', auth: req.headers.authorization, body: Buffer.concat(chunks).toString('utf8') });
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(reply(req.url ?? '')));
    });
  });
  return new Promise((resolve) =>
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as { port: number }).port;
      resolve({ origin: `http://127.0.0.1:${port}`, hits, close: () => new Promise((r) => server.close(() => r())) });
    }),
  );
}

function finding(over: Partial<Finding> = {}): Finding {
  return makeFinding({ rule: 'sql-injection', title: 'SQL built from input', severity: 'warning', category: 'security', source: 'static', description: 'd', recommendation: 'fix it', file: 'src/db.js', line: 1, ...over });
}
function report(target: string, findings: Finding[]): ScanReport {
  const stack = { stack: 'express' as const, language: 'javascript' as const, evidence: [] };
  return {
    target, startedAt: '', finishedAt: '', version: '0.0.0', stack,
    graph: { root: target, stack, entryPoints: ['index.js'], modules: [], routes: [], fileCount: 2 },
    findings, score: 80, summary: { critical: 0, warning: findings.length, info: 0, total: findings.length },
  };
}

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-p15-'));
  fs.mkdirSync(path.join(dir, 'src'));
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

function plant(): { findings: Finding[] } {
  const line = `const cfg = { q: "SELECT * FROM orders WHERE id=" + req.query.id, url: "postgres://admin:${FAKE.urlPass}@db.internal/app", mail: "${FAKE.email}", jwt: "${FAKE.jwt}", stripe: "${FAKE.stripe}", blob: "${FAKE.random}", h: "${FAKE.hex}", aws: "${FAKE.aws}" };`;
  fs.writeFileSync(path.join(dir, 'src', 'db.js'), `// header\n${line}\n`);
  fs.writeFileSync(path.join(dir, '.env'), `API_KEY=${FAKE.stripe}\nOWNER=${FAKE.email}\n`);
  return {
    findings: [
      finding({ line: 2, id: 'f-sql' }),
      finding({ rule: 'hardcoded-secret', title: 'Hardcoded secret', file: 'src/db.js', line: 2, id: 'f-secret', severity: 'critical' }),
      finding({ rule: 'env-not-ignored', title: '.env not ignored', file: '.env', line: 1, id: 'f-env' }),
    ],
  };
}

describe('OpenAI-compatible base URL (P1.5)', () => {
  it('posts to <base>/chat/completions on a non-OpenAI host with the key from the NAMED env var', async () => {
    const srv = await serve();
    try {
      const env = { MY_LLM_KEY: 'test-key-' + 'abc123' } as NodeJS.ProcessEnv;
      const router = new ModelRouter({ ...base, model: 'claude', aiBaseUrl: `${srv.origin}/custom/v1`, aiApiKeyEnv: 'MY_LLM_KEY', aiModel: 'my-local-model' }, {}, env);
      // the base URL selects the OpenAI-compatible provider, whatever model the config said
      const out = await router.analyze(report(dir, [finding()]));
      expect(out.summary).toMatch(/Row level security/);
      expect(srv.hits).toHaveLength(1);
      expect(srv.hits[0]!.url).toBe('/custom/v1/chat/completions');
      expect(srv.hits[0]!.auth).toBe('Bearer test-key-abc123');
      expect(JSON.parse(srv.hits[0]!.body).model).toBe('my-local-model');
      expect(router.sendsExternally).toBe(false); // loopback server: nothing leaves the machine
    } finally {
      await srv.close();
    }
  });

  it('flags and the DEPLOYREADY_AI_BASE_URL environment select the same thing; no key header when none is set', async () => {
    const srv = await serve();
    try {
      const env: NodeJS.ProcessEnv = {};
      exportAiFlags({ aiBaseUrl: `${srv.origin}/v1`, aiModel: 'm' }, env);
      expect(env.DEPLOYREADY_AI_BASE_URL).toBe(`${srv.origin}/v1`);
      const router = new ModelRouter(base, {}, env);
      expect(router.isConfigured()).toBe(true);
      await router.analyze(report(dir, []));
      expect(srv.hits[0]!.auth).toBeUndefined();
    } finally {
      await srv.close();
    }
  });

  it('a remote base URL is an external send; plain http to a remote host and credentials in the URL are refused', async () => {
    const r = new ModelRouter({ ...base, aiBaseUrl: 'https://llm.example.test/v1' }, {}, {});
    expect(r.sendsExternally).toBe(true);
    expect(() => chatCompletionsUrl('http://llm.example.test/v1')).toThrow(/https/);
    expect(() => chatCompletionsUrl('https://user:pw@llm.example.test/v1')).toThrow(/credentials/);
    expect(chatCompletionsUrl('https://llm.example.test/v1/')).toBe('https://llm.example.test/v1/chat/completions');
    await expect(new ModelRouter({ ...base, aiBaseUrl: 'http://llm.example.test/v1' }, {}, {}).analyze(report(dir, []))).rejects.toThrow(/https/);
  });

  it('the key comes only from the named environment variable', () => {
    expect(resolveOpenAiKey({ ...base, aiApiKeyEnv: 'K' }, { K: ' v ' })).toBe('v');
    expect(resolveOpenAiKey({ ...base, aiApiKeyEnv: 'not a name!' }, { 'not a name!': 'x' })).toBeNull();
    expect(resolveOpenAiKey({ ...base, openaiApiKey: 'fromconfig' }, {})).toBe('fromconfig');
    expect(applyAiOverrides(base, { DEPLOYREADY_AI_BASE_URL: 'https://x.test/v1' }).model).toBe('openai');
  });
});

describe('Ollama host', () => {
  it('parses host, host:port and URLs; 0.0.0.0 is a bind address', () => {
    expect(ollamaOrigin(undefined, 11434)).toBe('http://127.0.0.1:11434');
    expect(ollamaOrigin('gpu-box', 11434)).toBe('http://gpu-box:11434');
    expect(ollamaOrigin('gpu-box:9999', 11434)).toBe('http://gpu-box:9999');
    expect(ollamaOrigin('https://ollama.example.test', 11434)).toBe('https://ollama.example.test');
    expect(ollamaOrigin('0.0.0.0:11434', 1)).toBe('http://127.0.0.1:11434');
  });

  it('calls the configured host (OLLAMA_HOST); remote hosts count as external, loopback hosts do not', async () => {
    const srv = await serve();
    try {
      const host = srv.origin.replace('http://', '');
      const router = new ModelRouter({ ...base, model: 'ollama' }, {}, { OLLAMA_HOST: host });
      await router.analyze(report(dir, []));
      expect(srv.hits[0]!.url).toBe('/api/chat');
      expect(router.sendsExternally).toBe(false);
      expect(new ModelRouter({ ...base, model: 'ollama' }, {}, { OLLAMA_HOST: 'gpu-box:11434' }).sendsExternally).toBe(true);
      expect(new ModelRouter({ ...base, model: 'ollama' }, {}, {}).sendsExternally).toBe(false);
    } finally {
      await srv.close();
    }
  });
});

describe('--ai-review-snippets (opt-in) and the outbound payload', () => {
  async function send(snippets: boolean): Promise<{ body: string; notice: string }> {
    const srv = await serve();
    try {
      const { findings } = plant();
      const env: NodeJS.ProcessEnv = {};
      exportAiFlags({ aiBaseUrl: `${srv.origin}/v1`, aiReviewSnippets: snippets }, env);
      const router = new ModelRouter(base, {}, env);
      const notice = router.sendNotice(report(dir, findings));
      await router.analyze(report(dir, findings));
      return { body: srv.hits[0]!.body, notice };
    } finally {
      await srv.close();
    }
  }

  it('default (off): metadata only, no code at all, and the notice says so', async () => {
    const { body, notice } = await send(false);
    expect(body).toContain('sql-injection');
    expect(body).toContain('src/db.js');
    const user = String(JSON.parse(body).messages[1].content);
    expect(user).not.toContain('flaggedLine');
    expect(body).not.toContain('SELECT * FROM orders');
    expect(body).not.toContain('req.query');
    expect(notice).toMatch(/metadata only .*no source code/);
  });

  it('on: a redacted flagged line is sent, and no planted secret ever reaches the outbound payload', async () => {
    const { body, notice } = await send(true);
    expect(String(JSON.parse(body).messages[1].content)).toContain('flaggedLine');
    expect(body).toContain('SELECT * FROM orders'); // the useful, non-secret part of the line
    for (const [name, secret] of Object.entries(FAKE)) expect({ name, leaked: body.includes(secret) }).toEqual({ name, leaked: false });
    for (const part of [FAKE.jwt.split('.')[1]!, FAKE.jwt.split('.')[2]!, 'victim-corp', FAKE.urlPass]) expect(body).not.toContain(part);
    expect(body).not.toContain('postgres://admin');
    expect(notice).toMatch(/--ai-review-snippets/);
    expect(notice).toMatch(/1 redacted flagged line/); // the secret and .env findings send no line at all
  });

  it('secret findings and .env files send no line; paths outside the project and missing lines are ignored', () => {
    const { findings } = plant();
    const snips = collectSnippets(report(dir, [...findings, finding({ id: 'f-out', file: '../outside.js', line: 1 }), finding({ id: 'f-far', line: 999 })]));
    expect(Object.keys(snips)).toEqual(['f-sql']);
  });

  it('redactSnippetLine replaces secrets, emails, JWTs, URL credentials, hex and random strings, keeps ordinary code', () => {
    const out = redactSnippetLine(`const a = "${FAKE.email}"; fetch("https://u:${FAKE.urlPass}@h.test/x", { headers: { x: "${FAKE.jwt}", y: "${FAKE.random}", z: "${FAKE.hex}" } }); const userProfileSettingsManagerFactory = build(req.query.id);`);
    for (const s of [FAKE.email, FAKE.urlPass, FAKE.jwt, FAKE.random, FAKE.hex]) expect(out).not.toContain(s);
    expect(out).toContain('«EMAIL»');
    expect(out).toContain('«JWT»');
    expect(out).toContain('req.query.id');
    expect(out).toContain('userProfileSettingsManagerFactory');
    expect(redactSnippetLine(out)).toBe(out); // idempotent
  });
});

describe('prompt priority (regression: dev-only advisory vs RLS off)', () => {
  const windowsAdvisory = finding({ rule: 'dependency-vulnerability', title: 'Windows-only path traversal in tooling-pkg (dev dependency)', severity: 'critical', file: 'package-lock.json', line: undefined, id: 'f-dep' });
  const rlsOff = finding({ rule: 'rls-not-enabled', title: 'Table "orders" has no row level security', severity: 'warning', file: 'supabase/migrations/001.sql', line: 3, id: 'f-rls' });

  it('lists the RLS issue before the Windows-only advisory and tells the model so; the model may not clear findings', () => {
    expect(prioritizeFindings([windowsAdvisory, rlsOff]).map((f) => f.id)).toEqual(['f-rls', 'f-dep']);
    const p = PromptBuilder.build(report('/tmp/x', [windowsAdvisory, rlsOff]));
    const sent = JSON.parse(p.user.slice(p.user.indexOf('{')));
    expect(sent.findings.map((f: { rule: string }) => f.rule)).toEqual(['rls-not-enabled', 'dependency-vulnerability']);
    expect(p.system).toMatch(/NOT clear, downgrade, dismiss/);
    expect(p.system).toMatch(/Windows-only\) advisories as the top risk/);
  });

  it('with no authorization finding the order is just by severity', () => {
    expect(prioritizeFindings([finding({ id: 'a', severity: 'info' }), windowsAdvisory]).map((f) => f.id)).toEqual(['f-dep', 'a']);
  });
});
