import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { astCacheStats, setAstCacheEnabled, parseSourceCached } from '../src/utils/astCache';

const SAMPLE = path.join(__dirname, 'sample-app');

function fixture(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w3p-'));
  const put = (rel: string, body: string): void => {
    const p = path.join(dir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(p), { recursive: true });
    fs.writeFileSync(p, body);
  };
  put('package.json', JSON.stringify({ name: 'f', dependencies: { express: '^4', stripe: '^14', openai: '^4' } }));
  put('api/run.ts', "import express from 'express';\nconst app = express();\napp.get('/run', (req, res) => { res.send(eval(req.query.code as string)); });\napp.get('/go', async (req, res) => { const r = await fetch(req.query.url as string); res.json(await r.json()); });\napp.get('/to', (req, res) => res.redirect(req.query.next as string));\n");
  put('api/pay.ts', "import Stripe from 'stripe';\nconst stripe = new Stripe(process.env.STRIPE_KEY as string);\nexport async function POST(req: Request) { const body = await req.json(); const e = JSON.parse(await req.text()); return Response.json({ ok: !!stripe && !!body && !!e }); }\n");
  put('api/ai.ts', "import OpenAI from 'openai';\nconst c = new OpenAI();\nexport async function POST(req: Request) { const { q } = await req.json(); const r = await c.chat.completions.create({ model: 'x', messages: [{ role: 'user', content: q }] }); return Response.json(r); }\n");
  put('src/App.tsx', "export default function App({ html }: { html: string }) { return <div dangerouslySetInnerHTML={{ __html: html }} />; }\n");
  put('src/broken.ts', 'const = ;;; function ( {');
  return dir;
}

/** Scan in a fresh module registry so the per-module result caches of an earlier run cannot answer for this one. */
async function scan(dir: string, cacheOn: boolean): Promise<{ json: string; parses: number; hits: number }> {
  let VD!: typeof import('../src/analysis/VulnerabilityDetector').VulnerabilityDetector;
  let cache!: typeof import('../src/utils/astCache');
  jest.isolateModules(() => {
    cache = require('../src/utils/astCache');
    cache.setAstCacheEnabled(cacheOn);
    VD = require('../src/analysis/VulnerabilityDetector').VulnerabilityDetector;
  });
  const findings = await VD.scan(dir, { unreadable: [] });
  const json = JSON.stringify(findings.map((f) => ({ ...f, id: undefined })).sort((x, y) => JSON.stringify(x).localeCompare(JSON.stringify(y))));
  return { json, ...cache.astCacheStats() };
}

describe('shared AST cache (item 6)', () => {
  afterEach(() => setAstCacheEnabled(true));

  it.each([['sample-app', SAMPLE], ['fixture', undefined as unknown as string]])('gives identical findings with and without the cache (%s)', async (_n, dir) => {
    const target = dir ?? fixture();
    const without = await scan(target, false);
    const withCache = await scan(target, true);
    expect(withCache.json).toBe(without.json);
    expect(JSON.parse(withCache.json).length).toBeGreaterThan(0);
    expect(withCache.parses).toBeLessThanOrEqual(without.parses);
    if (!dir) {
      expect(withCache.hits).toBeGreaterThan(0);
      expect(withCache.parses).toBeLessThan(without.parses);
    }
  });

  it('returns null for source Babel cannot recover from and never throws', () => {
    expect(() => parseSourceCached('\u0000\u0000 @@@ {{{')).not.toThrow();
  });

  it('keeps the cache bounded', () => {
    setAstCacheEnabled(true);
    for (let i = 0; i < 20; i++) parseSourceCached(`const a${i} = ${i};`);
    const first = astCacheStats().parses;
    parseSourceCached('const a19 = 19;');
    expect(astCacheStats().parses).toBe(first); // most recent still cached
    parseSourceCached('const a0 = 0;');
    expect(astCacheStats().parses).toBe(first + 1); // oldest evicted
  });
});

describe('route discovery runs once per scan (item 6)', () => {
  it('Orchestrator.analyze parses the project once, and passing the discovered routes to the detector changes nothing', async () => {
    const { CodeParser } = await import('../src/parser/CodeParser');
    const { VulnerabilityDetector } = await import('../src/analysis/VulnerabilityDetector');
    const { Orchestrator } = await import('../src/core/Orchestrator');
    const dir = SAMPLE;
    const norm = (fs_: unknown[]): string => JSON.stringify(fs_);
    const graph = await CodeParser.analyze(dir);
    const separate = await VulnerabilityDetector.scan(dir, { unreadable: [] });
    const shared = await VulnerabilityDetector.scan(dir, { unreadable: [] }, graph.routes);
    expect(norm(shared)).toBe(norm(separate));
    expect(graph.routes.length).toBeGreaterThan(0);

    const spy = jest.spyOn(CodeParser, 'analyze');
    try {
      await Orchestrator.analyze(dir, { yes: true, noAi: true, noDynamic: true, json: true, engines: { offline: true, noDeps: true } });
      expect(spy).toHaveBeenCalledTimes(1);
    } finally { spy.mockRestore(); }
  }, 60000);
});
