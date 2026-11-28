import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { CodeParser } from '../src/parser/CodeParser';
import { FileWalker } from '../src/utils/FileWalker';
import { discoverNextRoutes } from '../src/parser/nextRoutes';

const NEXT_PKG = JSON.stringify({ dependencies: { next: '15.0.0' } });
const COMPUTED = 'const basePath = process.env.IS_DEMO === "1" ? "/demo" : "";\nconst nextConfig = { basePath, assetPrefix: basePath };\nexport default nextConfig;\n';

function project(files: Record<string, string>): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w3-next-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = path.join(dir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, content);
  }
  return dir;
}
const base = {
  'package.json': NEXT_PKG,
  'next.config.ts': COMPUTED,
  'app/(chat)/api/chat/route.ts': 'export async function POST() {}\n',
  'app/(chat)/api/history/route.ts': 'export async function GET() {}\nexport async function DELETE() {}\n',
};

describe('Next.js computed basePath (w3)', () => {
  it('still discovers routes (basePath \'\') and marks the discovery', async () => {
    const dir = project(base);
    try {
      const walked = await FileWalker.walk(dir);
      const d = await discoverNextRoutes(walked);
      expect(d.basePathUnknown).toBe(true);
      expect(d.routes.map((r) => `${r.method} ${r.path}`).sort()).toEqual(['DELETE /api/history', 'GET /api/history', 'POST /api/chat']);
      expect(d.notes.join('\n')).toMatch(/assuming no basePath/);
      const graph = await CodeParser.analyze(dir);
      expect(graph.routes.length).toBe(3);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it('.deployready.json next.basePath sets the prefix and clears the unknown flag', async () => {
    const dir = project({ ...base, '.deployready.json': JSON.stringify({ next: { basePath: '/demo' } }) });
    try {
      const d = await discoverNextRoutes(await FileWalker.walk(dir));
      expect(d.basePathUnknown).toBeUndefined();
      expect(d.routes.map((r) => r.path).sort()).toEqual(['/demo/api/chat', '/demo/api/history', '/demo/api/history']);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });

  it('a literal basePath is still read from next.config and an invalid config value is ignored', async () => {
    const dir = project({ ...base, 'next.config.ts': "export default { basePath: '/docs' };\n", '.deployready.json': JSON.stringify({ next: { basePath: 5 } }) });
    try {
      const d = await discoverNextRoutes(await FileWalker.walk(dir));
      expect(d.routes.every((r) => r.path.startsWith('/docs/api/'))).toBe(true);
      expect(d.basePathUnknown).toBeUndefined();
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});
