/**
 * MCP agent path: the server never scans a home folder or filesystem root, adopts the client's
 * workspace root (MCP roots) when it was started outside a project, and serves the copyable prompt
 * that docs/MCP.md documents.
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { pathToFileURL } from 'url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ListRootsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { DeployReadyTools } from '../src/mcp/tools';
import { buildMcpServer } from '../src/mcp/server';
import { pickRoot, unsafeRootReason } from '../src/mcp/roots';
import { SCAN_AND_FIX_PROMPT, SCAN_REPORT_PROMPT } from '../src/mcp/prompt';

function project(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-mcp-roots-'));
  fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"p","version":"1.0.0"}');
  fs.writeFileSync(path.join(dir, 'app.js'), "const crypto = require('crypto');\ncrypto.createHash('md5').update('x').digest('hex');\n");
  return dir;
}

const fsRoot = path.parse(process.cwd()).root;
const text = (r: unknown) => (r as { content: { text: string }[] }).content[0]!.text;

async function connect(tools: DeployReadyTools, roots?: string[]): Promise<Client> {
  const server = buildMcpServer(tools);
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'test', version: '0' }, roots ? { capabilities: { roots: {} } } : {});
  if (roots) client.setRequestHandler(ListRootsRequestSchema, async () => ({ roots: roots.map((r) => ({ uri: r })) }));
  await Promise.all([server.connect(a), client.connect(b)]);
  return client;
}

describe('MCP root safety', () => {
  it('flags filesystem roots, the home folder and its ancestors, and accepts project folders', () => {
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-home-'));
    const proj = path.join(home, 'proj');
    fs.mkdirSync(proj);
    expect(unsafeRootReason(fsRoot, home)).toBe('a filesystem root');
    expect(unsafeRootReason(home, home)).toBe('your home folder');
    expect(unsafeRootReason(path.dirname(home), home)).toBe('a folder that contains your home folder');
    expect(unsafeRootReason(proj, home)).toBeUndefined();
  });

  it('pickRoot skips non-file, missing and unsafe roots', () => {
    const dir = project();
    const picked = pickRoot([
      { uri: 'https://example.com/x' },
      { uri: pathToFileURL(path.join(dir, 'missing')).href },
      { uri: pathToFileURL(fsRoot).href },
      { uri: pathToFileURL(dir).href },
    ]);
    expect(picked).toBe(fs.realpathSync(dir));
  });

  it('a server started in a filesystem root refuses to scan and explains the setup', async () => {
    const tools = new DeployReadyTools(fsRoot);
    expect(tools.needsRoot).toBe(true);
    await expect(tools.scan()).rejects.toThrow(/will not scan/);
    const client = await connect(tools);
    try {
      expect(client.getInstructions()).toMatch(/workspace roots/);
      const res = await client.callTool({ name: 'scan', arguments: {} });
      expect(res.isError).toBe(true);
      expect(text(res)).toMatch(/workspaceFolder/);
    } finally {
      await client.close();
    }
  });

  it('adopts the client workspace root (MCP roots) and scans it', async () => {
    const dir = project();
    const tools = new DeployReadyTools(fsRoot);
    const client = await connect(tools, [pathToFileURL(fsRoot).href, pathToFileURL(dir).href]);
    try {
      const res = await client.callTool({ name: 'scan', arguments: {} });
      expect(res.isError).toBeFalsy();
      const body = JSON.parse(text(res));
      expect(body.target).toBe(fs.realpathSync(dir));
      expect(body.findings.some((f: { rule: string }) => f.rule === 'weak-hash')).toBe(true);
      expect(tools.root).toBe(fs.realpathSync(dir));
      // The root is fixed once chosen: a later adoptRoot is ignored and paths stay confined.
      expect(tools.adoptRoot(os.tmpdir())).toBe(false);
      const out = await client.callTool({ name: 'scan', arguments: { path: '..' } });
      expect(out.isError).toBe(true);
    } finally {
      await client.close();
    }
  }, 60_000);

  it('a server started in a project ignores client roots', async () => {
    const dir = project();
    const other = project();
    const tools = new DeployReadyTools(dir);
    expect(tools.needsRoot).toBe(false);
    expect(tools.adoptRoot(other)).toBe(false);
    const client = await connect(tools, [pathToFileURL(other).href]);
    try {
      const body = JSON.parse(text(await client.callTool({ name: 'scan', arguments: {} })));
      expect(body.target).toBe(fs.realpathSync(dir));
    } finally {
      await client.close();
    }
  }, 60_000);
});

describe('MCP prompts', () => {
  it('serves scan_and_fix and scan_report with the documented text', async () => {
    const client = await connect(new DeployReadyTools(project()));
    try {
      const names = (await client.listPrompts()).prompts.map((p) => p.name).sort();
      expect(names).toEqual(['scan_and_fix', 'scan_report']);
      const fix = await client.getPrompt({ name: 'scan_and_fix' });
      expect((fix.messages[0]!.content as { text: string }).text).toBe(SCAN_AND_FIX_PROMPT);
      const report = await client.getPrompt({ name: 'scan_report' });
      expect((report.messages[0]!.content as { text: string }).text).toBe(SCAN_REPORT_PROMPT);
    } finally {
      await client.close();
    }
  });

  it('docs/MCP.md contains both prompts verbatim, and they name only real tools', async () => {
    const doc = fs.readFileSync(path.join(__dirname, '..', 'docs', 'MCP.md'), 'utf8').replace(/\r\n/g, '\n');
    expect(doc).toContain(SCAN_AND_FIX_PROMPT);
    expect(doc).toContain(SCAN_REPORT_PROMPT);
    const client = await connect(new DeployReadyTools(project(), { allowFixes: true, allowLive: true }));
    try {
      const real = new Set((await client.listTools()).tools.map((t) => t.name));
      for (const p of [SCAN_AND_FIX_PROMPT, SCAN_REPORT_PROMPT]) {
        for (const m of p.matchAll(/`([a-z_]+)`/g)) {
          if (['fixed', 'inconclusive'].includes(m[1]!)) continue;
          expect(real.has(m[1]!)).toBe(true);
        }
      }
    } finally {
      await client.close();
    }
  });
});
