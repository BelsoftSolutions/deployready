import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';
import type { AddressInfo } from 'net';
import { ConfigManager } from '../src/config/ConfigManager';
import { COUNT_KEYS, PAYLOAD_KEYS, buildPayload } from '../src/telemetry/payload';
import { ASK_LINE, afterScan, disabledReason, postPing, resetInstallId, setTelemetry } from '../src/telemetry/telemetry';
import { pingCommandFor } from '../src/cli/telemetryCmd';

const report = { summary: { critical: 2, warning: 3, info: 4, total: 9 }, release: { state: 'not-ready' } } as never;
const scan = { command: 'quick' as const, report, durationMs: 1234 };

let home: string;
let server: http.Server;
let url: string;
let received: Array<{ method?: string; body: string }>;

beforeEach(async () => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'w7-tel-'));
  jest.spyOn(require('os') as typeof os, 'homedir').mockReturnValue(home);
  received = [];
  server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      received.push({ method: req.method, body });
      res.end('ok');
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/v1/ping`;
});
afterEach(async () => {
  jest.restoreAllMocks();
  await new Promise((r) => server.close(r));
});

const env = (extra: Record<string, string> = {}): NodeJS.ProcessEnv => ({ DEPLOYREADY_TELEMETRY_URL: url, ...extra });
const none = (): void => undefined;

describe('payload contract', () => {
  it('has exactly the documented key set', () => {
    const p = buildPayload({ installId: 'id', version: '1.2.3', command: 'quick', report, durationMs: 5, now: new Date('2026-05-04T23:59:59Z') });
    expect(Object.keys(p).sort()).toEqual([...PAYLOAD_KEYS].sort());
    expect(Object.keys(p.counts).sort()).toEqual([...COUNT_KEYS].sort());
    expect(p).toMatchObject({ v: 1, day: '2026-05-04', releaseState: 'not-ready', counts: { critical: 2, warning: 3, info: 4 } });
  });
  it('fails when a key is not in docs/TELEMETRY.md', () => {
    const doc = fs.readFileSync(path.join(__dirname, '..', 'docs', 'TELEMETRY.md'), 'utf8');
    for (const k of [...PAYLOAD_KEYS, ...COUNT_KEYS]) expect(doc).toContain('`' + k + '`');
  });
});

describe('gate', () => {
  it('names every disabling condition', () => {
    const base = { env: {}, tty: true };
    expect(disabledReason(base)).toBeNull();
    expect(disabledReason({ ...base, env: { DO_NOT_TRACK: '1' } })).toMatch(/DO_NOT_TRACK/);
    expect(disabledReason({ ...base, env: { DEPLOYREADY_TELEMETRY: '0' } })).toMatch(/DEPLOYREADY_TELEMETRY/);
    expect(disabledReason({ ...base, env: { CI: 'true' } })).toMatch(/CI/);
    expect(disabledReason({ ...base, ci: true })).toMatch(/CI/);
    expect(disabledReason({ ...base, json: true })).toMatch(/json/);
    expect(disabledReason({ ...base, mcp: true })).toMatch(/MCP/);
    expect(disabledReason({ ...base, offline: true })).toMatch(/offline/);
    expect(disabledReason({ ...base, tty: false })).toMatch(/terminal/);
    expect(disabledReason({ ...base, env: { DO_NOT_TRACK: '0' } })).toBeNull();
  });
  it('maps commands', () => {
    expect(pingCommandFor('quick', {})).toBe('quick');
    expect(pingCommandFor('quick', { deep: true })).toBe('deep');
    expect(pingCommandFor('quick', { ci: true })).toBe('ci');
    expect(pingCommandFor('analyze', {})).toBe('analyze');
    expect(pingCommandFor('config', {})).toBeUndefined();
    expect(pingCommandFor('mcp', {})).toBeUndefined();
  });
});

describe('sending', () => {
  it('is off by default: nothing sent, notice shown once, then silent', async () => {
    const lines: string[] = [];
    const ctx = { env: env(), tty: true };
    expect(await afterScan(scan, ctx, (l) => lines.push(l))).toBe('asked');
    expect(lines).toEqual([ASK_LINE]);
    expect(await afterScan(scan, ctx, (l) => lines.push(l))).toBe('skipped');
    expect(lines).toHaveLength(1);
    expect(received).toHaveLength(0);
    expect(await ConfigManager.loadTelemetry()).toEqual({ enabled: false, asked: true });
  });

  it('answering the notice does not make the config look like `init` ran', async () => {
    await afterScan(scan, { env: env(), tty: true }, none);
    expect(fs.existsSync(ConfigManager.configPath())).toBe(true);
    expect(await ConfigManager.exists()).toBe(false);
  });

  it('sends exactly one documented payload when on', async () => {
    const s = await setTelemetry(true);
    expect(s.installId).toMatch(/^[0-9a-f-]{36}$/);
    expect(await afterScan(scan, { env: env(), tty: true }, none)).toBe('sent');
    expect(received).toHaveLength(1);
    expect(received[0].method).toBe('POST');
    const body = JSON.parse(received[0].body);
    expect(Object.keys(body).sort()).toEqual([...PAYLOAD_KEYS].sort());
    expect(body.installId).toBe(s.installId);
    expect(body.command).toBe('quick');
    expect(JSON.stringify(body)).not.toContain(home);
  });

  const blocked: Array<[string, Record<string, unknown>, Record<string, string>]> = [
    ['CI env', {}, { CI: '1' }],
    ['--ci', { ci: true }, {}],
    ['--json', { json: true }, {}],
    ['--offline', { offline: true }, {}],
    ['MCP', { mcp: true }, {}],
    ['non-TTY', { tty: false }, {}],
    ['DO_NOT_TRACK=1', {}, { DO_NOT_TRACK: '1' }],
    ['DEPLOYREADY_TELEMETRY=0', {}, { DEPLOYREADY_TELEMETRY: '0' }],
  ];
  it.each(blocked)('sends nothing and never asks even when on: %s', async (_n, ctx, e) => {
    await setTelemetry(true);
    expect(await afterScan(scan, { tty: true, ...ctx, env: env(e) }, none)).toBe('skipped');
    expect(received).toHaveLength(0);
  });
  it.each(blocked)('never asks: %s', async (_n, ctx, e) => {
    const lines: string[] = [];
    expect(await afterScan(scan, { tty: true, ...ctx, env: env(e) }, (l) => lines.push(l))).toBe('skipped');
    expect(lines).toHaveLength(0);
    expect((await ConfigManager.loadTelemetry()).asked).toBe(false);
  });

  it('off removes the id; reset makes a new one', async () => {
    const a = await setTelemetry(true);
    const b = await resetInstallId();
    expect(b.installId).toBeTruthy();
    expect(b.installId).not.toBe(a.installId);
    await setTelemetry(false);
    expect((await ConfigManager.loadTelemetry()).installId).toBeUndefined();
  });

  it('an unreachable or silent receiver fails quietly and quickly', async () => {
    const p = buildPayload({ installId: 'x', version: '1', command: 'quick', report, durationMs: 1 });
    expect(await postPing('http://127.0.0.1:1/v1/ping', p, 500)).toBe(false);
    expect(await postPing('http://example.com/plain-http', p, 500)).toBe(false);
    const hang = http.createServer(() => undefined);
    await new Promise<void>((r) => hang.listen(0, '127.0.0.1', r));
    const t0 = Date.now();
    expect(await postPing(`http://127.0.0.1:${(hang.address() as AddressInfo).port}/`, p, 300)).toBe(false);
    expect(Date.now() - t0).toBeLessThan(2000);
    (hang as http.Server & { closeAllConnections?: () => void }).closeAllConnections?.();
    await new Promise((r) => hang.close(r));
  });

  it('keeps unrelated config keys when saving the setting', async () => {
    fs.mkdirSync(path.join(home, '.deployready'), { recursive: true });
    fs.writeFileSync(ConfigManager.configPath(), JSON.stringify({ model: 'openai', ollamaPort: 1234 }));
    await setTelemetry(true);
    const raw = JSON.parse(fs.readFileSync(ConfigManager.configPath(), 'utf8'));
    expect(raw).toMatchObject({ model: 'openai', ollamaPort: 1234, telemetry: { enabled: true, asked: true } });
    expect(await ConfigManager.exists()).toBe(true);
  });
});
