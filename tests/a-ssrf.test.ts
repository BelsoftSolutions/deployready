import { ssrfJs, ssrfPython } from '../src/analysis/web/ssrf';

const js = (src: string, p = 'server.js') => ssrfJs(p, src).map((f) => `${f.rule}:${f.severity}:${f.line}`);
const py = (src: string, p = 'app.py') => ssrfPython(p, src, src.split('\n')).map((f) => `${f.rule}:${f.severity}:${f.line}`);

describe('ssrf (JS/TS)', () => {
  it.each([
    ['fetch of req.query.url', `app.get('/p', async (req, res) => { const r = await fetch(req.query.url); res.send(await r.text()); });`],
    ['axios.get via destructured body', `const axios = require('axios');\napp.post('/p', async (req, res) => { const { target } = req.body; const r = await axios.get(target); res.json(r.data); });`],
    ['needle.get with concatenated origin (NodeGoat)', `const needle = require('needle');\nthis.show = (req, res) => { const url = req.query.url + req.query.symbol; return needle.get(url, () => {}); };`],
    ['template where user controls the host', 'app.get("/p", async (req, res) => { await fetch(`http://${req.query.host}/status`); });'],
    ['got with url option', `import got from 'got';\napp.get('/p', async (req, res) => { await got({ url: req.query.u }); });`],
    ['https.get with host option', `const https = require('https');\napp.get('/p', (req, res) => { https.get({ host: req.query.h, path: '/' }, () => {}); });`],
    ['next route handler searchParams', `export async function GET(req: Request) { const u = new URL(req.url).searchParams.get('url'); const r = await fetch(u!); return Response.json(await r.json()); }`],
    ['formData value in a server action', `'use server'; export async function pull(formData: FormData) { const r = await fetch(formData.get('feed') as string); return r.text(); }`],
    ['fetch of unvalidated imageUrl (juice-shop)', `export function upload() { return async (req, res) => { const url = req.body.imageUrl; if (url.match(/(.)*solve\\/challenges\\/server-side(.)*/) !== null) { req.app.locals.x = true; } const response = await fetch(url); }; }`],
  ])('flags %s', (_n, src) => {
    expect(js(src)).toEqual([expect.stringMatching(/^ssrf:critical:/)]);
  });

  it.each([
    ['constant origin, id interpolated into path', 'app.get("/u/:id", async (req, res) => { const r = await fetch(`https://api.example.com/users/${req.params.id}`); res.json(await r.json()); });'],
    ['constant origin with query string', 'app.get("/s", async (req, res) => { await fetch("https://api.example.com/search?q=" + encodeURIComponent(req.query.q)); });'],
    ['constant url', `app.get('/x', async () => { await fetch('https://example.com/health'); });`],
    ['axios with baseURL constant and path from user', `app.get('/x', async (req, res) => { await axios.get('https://api.example.com/v1/' + req.params.name); });`],
    ['hostname checked against an allowlist before the call', `const ALLOWED = new Set(['api.example.com']);\napp.get('/p', async (req, res) => { const u = new URL(req.query.url); if (!ALLOWED.has(u.hostname)) return res.status(400).end(); await fetch(u); });`],
    ['allowlist includes() on the parsed host', `const hosts = ['a.com', 'b.com'];\napp.get('/p', async (req, res) => { const target = req.query.url; const host = new URL(target).hostname; if (!hosts.includes(host)) return res.sendStatus(403); await fetch(target); });`],
    ['validated by an isAllowedUrl helper', `app.get('/p', async (req, res) => { const url = req.body.url; if (!isAllowedUrl(url)) return res.sendStatus(400); await fetch(url); });`],
    ['client-side fetch of a prop (no request source)', `export function load(url) { return fetch(url); }`],
    ['url comes from an env var', `app.get('/x', async () => { await fetch(process.env.WEBHOOK_URL); });`],
    ['id from a lookup table', `const FEEDS = { a: 'https://a.example.com', b: 'https://b.example.com' };\napp.get('/f', async (req, res) => { await fetch(FEEDS[req.query.feed]); });`],
    ['text that only mentions fetch', `// fetch(req.query.url)\nconst s = "fetch(req.query.url)";`],
    ['own origin from the request URL', 'export async function GET(request: Request) { const { origin } = new URL(request.url); await fetch(`${origin}/api/ping`); }'],
    ['prefix check on the host of the URL', `app.get('/p', async (req, res) => { const u = req.query.u; if (!u.startsWith('https://cdn.example.com/')) return res.end(); await fetch(u); });`],
  ])('does not flag %s', (_n, src) => {
    expect(js(src)).toEqual([]);
  });

  it('does not treat an unrelated request() function as an HTTP client', () => {
    expect(js(`function request(u) { return u; }\napp.get('/p', (req) => request(req.query.u));`)).toEqual([]);
  });

  it('survives unparsable files', () => {
    expect(js('const = = fetch(req.query.url')).toBeInstanceOf(Array);
  });
});

describe('ssrf (Python)', () => {
  it.each([
    ['requests.get on a query arg', `from flask import request\nimport requests\n@app.route('/p')\ndef p():\n    url = request.args.get('url')\n    return requests.get(url).text\n`],
    ['requests.post with f-string host', `import requests\n@app.route('/p')\ndef p():\n    host = request.form['host']\n    return requests.post(f"http://{host}/hook").text\n`],
    ['fastapi param passed to httpx', `import httpx\n@router.get('/proxy')\nasync def proxy(url: str):\n    r = await httpx.get(url)\n    return r.text\n`],
    ['urlopen of request data', `from urllib.request import urlopen\n@app.route('/p')\ndef p():\n    return urlopen(request.args['u']).read()\n`],
  ])('flags %s', (_n, src) => {
    expect(py(src)).toEqual([expect.stringMatching(/^ssrf:critical:/)]);
  });

  it.each([
    ['constant origin with path variable', `import requests\n@app.route('/u/<id>')\ndef p(id):\n    return requests.get(f"https://api.example.com/users/{id}").text\n`],
    ['host allowlist check', `import requests\nfrom urllib.parse import urlparse\nALLOWED_HOSTS = {'api.example.com'}\n@app.route('/p')\ndef p():\n    url = request.args.get('url')\n    if urlparse(url).hostname not in ALLOWED_HOSTS:\n        return 'no', 400\n    return requests.get(url).text\n`],
    ['constant url', `import requests\ndef sync():\n    return requests.get('https://example.com/feed').json()\n`],
    ['commented out', `import requests\n@app.route('/p')\ndef p():\n    # requests.get(request.args.get('url'))\n    return ''\n`],
  ])('does not flag %s', (_n, src) => {
    expect(py(src)).toEqual([]);
  });
});
