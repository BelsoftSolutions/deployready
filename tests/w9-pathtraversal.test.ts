import { pathTraversalJs, pathTraversalPython } from '../src/analysis/vuln/pathTraversal';

const js = (src: string, p = 'server.js') => pathTraversalJs(p, src).map((f) => `${f.rule}:${f.severity}`);
const py = (src: string, p = 'app.py') => pathTraversalPython(p, src, src.split('\n')).map((f) => `${f.rule}:${f.severity}`);

describe('path-traversal (JS/TS)', () => {
  it.each([
    ['readFile of joined query value', `const fs = require('fs'); const path = require('path');\napp.get('/d', (req, res) => { fs.readFile(path.join(__dirname, 'up', req.query.name), (e, d) => res.send(d)); });`],
    ['createReadStream of a route param', `const fs = require('fs');\napp.get('/d/:f', (req, res) => { fs.createReadStream('/data/' + req.params.f).pipe(res); });`],
    ['res.sendFile without root', `const path = require('path');\napp.get('/r/:n', (req, res) => { res.sendFile(path.join(__dirname, 'r', req.params.n)); });`],
    ['next route searchParams', `import { readFile } from 'fs/promises';\nexport async function GET(request: Request) { const n = new URL(request.url).searchParams.get('n')!; return new Response(await readFile('./data/' + n)); }`],
    ['upload file name in a server action', `'use server';\nimport { writeFile } from 'fs/promises';\nexport async function up(formData: FormData) { const f = formData.get('file') as File; await writeFile('./public/' + f.name, Buffer.from(await f.arrayBuffer())); }`],
    ['fs.promises member', `import fs from 'fs';\napp.post('/w', async (req, res) => { await fs.promises.writeFile(req.body.path, 'x'); });`],
  ])('flags %s', (_n, src) => {
    expect(js(src)).toEqual(['path-traversal:critical']);
  });

  it.each([
    ['basename', `const fs = require('fs'); const path = require('path');\napp.get('/d', (req, res) => { fs.readFile(path.join('up', path.basename(req.query.name)), () => {}); });`],
    ['startsWith containment on the resolved path', `const fs = require('fs'); const path = require('path');\napp.get('/d', (req, res) => { const p = path.resolve('up', req.query.name); if (!p.startsWith(path.resolve('up'))) return res.sendStatus(400); fs.readFile(p, () => {}); });`],
    ['sendFile with a root option', `app.get('/r/:n', (req, res) => { res.sendFile(req.params.n, { root: '/srv/r' }); });`],
    ['allowlist', `const fs = require('fs');\nconst OK = ['a.txt'];\napp.get('/d', (req, res) => { const n = req.query.n; if (!OK.includes(n)) return res.sendStatus(404); fs.readFile('./d/' + n, () => {}); });`],
    ['constant path', `const fs = require('fs');\napp.get('/d', (req, res) => { fs.readFile('./static/a.txt', () => {}); });`],
    ['argv path in a script', `const fs = require('fs');\nconst f = process.argv[2];\nfs.readFileSync(f);`],
    ['generated stored name', `import { writeFile } from 'fs/promises';\nexport async function up(formData: FormData) { const f = formData.get('file') as File; await writeFile('./p/' + crypto.randomUUID(), Buffer.from(await f.arrayBuffer())); }`],
  ])('stays quiet for %s', (_n, src) => {
    expect(js(src)).toEqual([]);
  });

  it('returns nothing on unparsable input', () => {
    expect(js('const = = (')).toEqual([]);
  });
});

describe('path-traversal (Python)', () => {
  it('flags open() of a query-derived path', () => {
    expect(py(`@app.route('/r')\ndef r():\n    n = request.args.get('n')\n    return open(os.path.join('docs', n)).read()\n`)).toEqual(['path-traversal:critical']);
  });
  it('flags FastAPI route parameter reaching FileResponse', () => {
    expect(py(`@app.get('/f/{name}')\nasync def f(name: str):\n    return FileResponse('static/' + name)\n`)).toEqual(['path-traversal:critical']);
  });
  it('stays quiet with secure_filename', () => {
    expect(py(`@app.route('/r')\ndef r():\n    n = secure_filename(request.args.get('n'))\n    return open(os.path.join('docs', n)).read()\n`)).toEqual([]);
  });
  it('stays quiet for send_from_directory and constant paths', () => {
    expect(py(`@app.route('/r/<n>')\ndef r(n):\n    return send_from_directory('docs', n)\n`)).toEqual([]);
    expect(py(`def load():\n    return open('config.json').read()\n`)).toEqual([]);
  });
});
