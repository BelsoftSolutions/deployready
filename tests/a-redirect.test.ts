import { redirectJs, redirectPython } from '../src/analysis/web/redirect';

const js = (src: string, p = 'server.js') => redirectJs(p, src).map((f) => `${f.rule}:${f.severity}`);
const py = (src: string, p = 'app.py') => redirectPython(p, src, src.split('\n')).map((f) => `${f.rule}:${f.severity}`);

describe('open-redirect (JS/TS)', () => {
  it.each([
    ['res.redirect(req.query.url)', `app.get('/learn', (req, res) => res.redirect(req.query.url));`],
    ['res.redirect(status, value)', `app.get('/go', (req, res) => { const next = req.query.next; res.redirect(302, next); });`],
    ['writeHead Location', `http.createServer((req, res) => { res.writeHead(302, { Location: req.query.to }); res.end(); });`],
    ['setHeader Location', `app.get('/x', (req, res) => { res.setHeader('Location', req.body.back); res.status(302).end(); });`],
    ['NextResponse.redirect(new URL(x, request.url))', `export async function GET(request) { const next = request.nextUrl.searchParams.get('next'); return NextResponse.redirect(new URL(next, request.url)); }`],
    ['next/navigation redirect of searchParams', `import { redirect } from 'next/navigation';\nexport default function Page({ searchParams }) { redirect(searchParams.next); }`],
    ['bare slash then user value (//evil.com)', 'app.get("/x", (req, res) => res.redirect("/" + req.query.p));'],
    ['origin built from user host', 'app.get("/x", (req, res) => res.redirect(`https://${req.query.host}/home`));'],
  ])('flags %s', (_n, src) => {
    expect(js(src)).toEqual(['open-redirect:critical']);
  });

  it.each([
    ['constant target', `app.get('/x', (req, res) => res.redirect('/dashboard'));`],
    ['path under a fixed prefix', 'app.get("/x", (req, res) => res.redirect(`/items/${req.params.id}`));'],
    ['own origin plus path (supabase callback)', 'export async function GET(request) { const { searchParams, origin } = new URL(request.url); const next = searchParams.get("next") ?? "/"; return NextResponse.redirect(`${origin}${next}`); }'],
    ['single slash and not double slash check', `app.get('/x', (req, res) => { const n = req.query.next; if (!n.startsWith('/') || n.startsWith('//') || n.startsWith('/\\\\')) return res.redirect('/'); res.redirect(n); });`],
    ['allowlist comparison', `const ALLOWED = ['https://app.example.com/', 'https://docs.example.com/'];\napp.get('/x', (req, res) => { const n = req.query.next; if (!ALLOWED.includes(n)) return res.sendStatus(400); res.redirect(n); });`],
    ['hostname compared to constant', `app.get('/x', (req, res) => { const u = new URL(req.query.next, 'https://app.example.com'); if (u.hostname !== 'app.example.com') return res.sendStatus(400); res.redirect(u.toString()); });`],
    ['isSafeRedirect helper', `app.get('/x', (req, res) => { const n = req.query.next; if (!isSafeRedirect(n)) return res.redirect('/'); res.redirect(n); });`],
    ['id looked up from a map', `const PAGES = { home: '/', docs: '/docs' };\napp.get('/x', (req, res) => res.redirect(PAGES[req.query.p] || '/'));`],
    ['redirect from a session value', `app.get('/x', (req, res) => res.redirect(req.session.returnTo));`],
    ['text only', `const s = "res.redirect(req.query.url)";`],
  ])('does not flag %s', (_n, src) => {
    expect(js(src)).toEqual([]);
  });

  it.each([
    ['bare startsWith("/") (bypass with //evil.com)', `app.get('/x', (req, res) => { const n = req.query.next; if (!n.startsWith('/')) return res.redirect('/'); res.redirect(n); });`],
    ['startsWith of a trusted host without trailing slash', `app.get('/x', (req, res) => { const n = req.query.next; if (!n.startsWith('https://app.example.com')) return res.redirect('/'); res.redirect(n); });`],
  ])('warns when the check is bypassable: %s', (_n, src) => {
    expect(js(src)).toEqual(['open-redirect:warning']);
  });
});

describe('open-redirect (Python)', () => {
  it.each([
    ['flask redirect(request.args.get)', `from flask import redirect, request\n@app.route('/go')\ndef go():\n    return redirect(request.args.get('next'))\n`],
    ['django HttpResponseRedirect(request.GET[...])', `from django.http import HttpResponseRedirect\ndef go(request):\n    return HttpResponseRedirect(request.GET['next'])\n`],
    ['fastapi RedirectResponse(url=param)', `@app.get('/go')\nasync def go(next: str):\n    return RedirectResponse(url=next)\n`],
  ])('flags %s', (_n, src) => {
    expect(py(src)).toEqual(['open-redirect:critical']);
  });

  it.each([
    ['url_has_allowed_host_and_scheme', `def go(request):\n    nxt = request.GET.get('next')\n    if not url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}):\n        nxt = '/'\n    return HttpResponseRedirect(nxt)\n`],
    ['url_for target', `@app.route('/go')\ndef go():\n    return redirect(url_for('index', page=request.args.get('page')))\n`],
    ['constant', `def go(request):\n    return redirect('/home')\n`],
    ['single-slash check with double-slash rejection', `@app.route('/go')\ndef go():\n    nxt = request.args.get('next', '/')\n    if not nxt.startswith('/') or nxt.startswith('//'):\n        nxt = '/'\n    return redirect(nxt)\n`],
  ])('does not flag %s', (_n, src) => {
    expect(py(src)).toEqual([]);
  });
});
