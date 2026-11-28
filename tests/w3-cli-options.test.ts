import * as http from 'http';
import { buildProgram } from '../src/cli/Commands';
import { Orchestrator } from '../src/core/Orchestrator';
import type { AnalyzeOptions } from '../src/core/Orchestrator';
import { LocalhostDetector } from '../src/dynamic/LocalhostDetector';
import type { ScanReport } from '../src/types';

const stack = { stack: 'express' as const, language: 'javascript' as const, evidence: [] };
const emptyReport: ScanReport = {
  target: '.', startedAt: '', finishedAt: '', version: '0', stack,
  graph: { root: '.', stack, entryPoints: [], modules: [], routes: [], fileCount: 0 },
  findings: [], score: 100, summary: { critical: 0, warning: 0, info: 0, total: 0 },
};
const TOKEN = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJ1MSJ9.sig';

async function run(...args: string[]): Promise<{ opts?: AnalyzeOptions; stderr: string; stdout: string }> {
  const spy = jest.spyOn(Orchestrator, 'analyze').mockResolvedValue(emptyReport);
  const out: string[] = [], err: string[] = [];
  const l = jest.spyOn(console, 'log').mockImplementation((...a) => { out.push(a.join(' ')); });
  const e = jest.spyOn(console, 'error').mockImplementation((...a) => { err.push(a.join(' ')); });
  const w = jest.spyOn(console, 'warn').mockImplementation((...a) => { err.push(a.join(' ')); });
  try {
    await buildProgram().parseAsync(['node', 'deployready', 'analyze', '.', ...args]);
    return { opts: spy.mock.calls[0]?.[1] as AnalyzeOptions | undefined, stderr: err.join('\n'), stdout: out.join('\n') };
  } finally { spy.mockRestore(); l.mockRestore(); e.mockRestore(); w.mockRestore(); }
}

afterEach(() => { delete process.env.DEPLOYREADY_TOKEN; delete process.env.DEPLOYREADY_TOKEN_B; process.exitCode = 0; });

describe('analyze --active reads tokens from the environment (w3 item 4)', () => {
  it('falls back to DEPLOYREADY_TOKEN / DEPLOYREADY_TOKEN_B and does not warn', async () => {
    process.env.DEPLOYREADY_TOKEN = TOKEN; process.env.DEPLOYREADY_TOKEN_B = TOKEN + 'B';
    const r = await run('--active', '--json');
    expect(r.opts).toMatchObject({ active: true, token: TOKEN, tokenB: TOKEN + 'B' });
    expect(r.stderr + r.stdout).not.toContain(TOKEN);
    expect(r.stderr).not.toMatch(/command line/i);
  });
  it('warns once (without printing the token) when a token is passed on argv, and still uses it', async () => {
    const r = await run('--active', '--token', TOKEN);
    expect(r.opts).toMatchObject({ active: true, token: TOKEN });
    expect(r.stderr + r.stdout).toMatch(/DEPLOYREADY_TOKEN/);
    expect(r.stderr + r.stdout).not.toContain(TOKEN);
  });
  it('the flag wins over the environment', async () => {
    process.env.DEPLOYREADY_TOKEN = 'envtoken';
    expect((await run('--active', '--token', TOKEN)).opts?.token).toBe(TOKEN);
  });
  it('help text names the environment variables', () => {
    const cmd = buildProgram().commands.find((c) => c.name() === 'analyze')!;
    const h = cmd.helpInformation();
    expect(h).toMatch(/DEPLOYREADY_TOKEN_B/);
    expect(h).toMatch(/DEPLOYREADY_TOKEN\b/);
  });
});

describe('dynamic scan target --url (w3 item 5)', () => {
  it('passes --url through and makes --active-url the default dynamic target', async () => {
    expect((await run('--url', 'http://127.0.0.1:3456')).opts?.url).toBe('http://127.0.0.1:3456');
    expect((await run('--active-url', 'http://127.0.0.1:3457')).opts?.url).toBe('http://127.0.0.1:3457');
    expect((await run('--url', 'http://127.0.0.1:3456', '--active-url', 'http://127.0.0.1:3457')).opts?.url).toBe('http://127.0.0.1:3456');
  });
  it('refuses a non-loopback --url with a clear message', async () => {
    const r = await run('--url', 'https://example.com');
    expect(r.opts).toBeUndefined();
    expect(r.stderr).toMatch(/--url/);
    expect(r.stderr).toMatch(/loopback/i);
    expect(process.exitCode).toBe(1);
  });
  it('a non-loopback --active-url is not used as the dynamic target', async () => {
    const r = await run('--active-url', 'https://example.com', '--i-own-this-target', 'example.com');
    expect(r.opts?.url).toBeUndefined();
  });
  it('LocalhostDetector.fromUrl finds a server on an unusual port and refuses non-loopback', async () => {
    const srv = http.createServer((_q, s) => s.end('ok'));
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const port = (srv.address() as { port: number }).port;
    try {
      expect(await LocalhostDetector.fromUrl(`http://127.0.0.1:${port}/`)).toEqual({ port, baseUrl: `http://127.0.0.1:${port}` });
    } finally { await new Promise((r) => srv.close(r)); }
    expect(await LocalhostDetector.fromUrl(`http://127.0.0.1:${port}`)).toBeNull(); // closed now
    await expect(LocalhostDetector.fromUrl('http://example.com:3000')).rejects.toThrow(/loopback/i);
  });
});

describe('default ports (w3 item 5)', () => {
  it('include the common dev-server ports', async () => {
    const { ConfigManager } = await import('../src/config/ConfigManager');
    jest.spyOn(require('fs/promises'), 'readFile').mockRejectedValueOnce(Object.assign(new Error('x'), { code: 'ENOENT' }));
    const c = await ConfigManager.load();
    for (const p of [3000, 5000, 8000, 8080, 4000, 5173, 3001, 4200, 4321, 8787, 8888, 5001]) expect(c.defaultPorts).toContain(p);
    jest.restoreAllMocks();
  });
});

describe('--exclude is repeatable (w3 item 6)', () => {
  it('collects every --exclude into analyze options', async () => {
    expect((await run('--exclude', 'benchmark/**', '--exclude', 'tests/**')).opts?.exclude).toEqual(['benchmark/**', 'tests/**']);
    expect((await run()).opts?.exclude).toEqual([]);
  });
});
