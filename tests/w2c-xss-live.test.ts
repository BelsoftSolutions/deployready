import * as fs from 'fs';
import * as http from 'http';
import * as os from 'os';
import * as path from 'path';
import type { AddressInfo } from 'net';
import { DynamicTester } from '../src/dynamic/DynamicTester';
import type { Route } from '../src/types';

async function run(escape: boolean, type = 'text/html'): Promise<string[]> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-xss-'));
  fs.writeFileSync(path.join(dir, 'server.js'), 'app.get("/api/search", (req, res) => res.send("<p>" + req.query.q + "</p>"));\n');
  const server = http.createServer((req, res) => {
    const q = new URL(req.url ?? '/', 'http://x').searchParams.get('q') ?? '';
    res.setHeader('content-type', type);
    res.end(`<p>${escape ? q.replace(/</g, '&lt;') : q}</p>`);
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const routes: Route[] = [{ method: 'GET', path: '/api/search', file: 'server.js', line: 1, guarded: false }];
  try {
    const r = await DynamicTester.run(base, routes, { projectPath: dir });
    return r.findings.filter((f) => f.rule === 'xss-sink').map((f) => f.severity);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('live reflected-XSS probe', () => {
  it('flags an unescaped echo', async () => expect(await run(false)).toEqual(['critical']));
  it('is quiet when markup is escaped or the response is not HTML', async () => {
    expect(await run(true)).toEqual([]);
    expect(await run(false, 'application/json')).toEqual([]);
  });
});
