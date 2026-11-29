import { corsJs } from '../src/analysis/web/cors';

const run = (src: string, p = 'server.js') => corsJs(p, src).map((f) => `${f.rule}:${f.severity}`);

describe('cors-reflected-origin', () => {
  it.each([
    ['reflected Origin header with credentials header (vibe)', `app.use((req, res, next) => { res.setHeader('Access-Control-Allow-Origin', req.headers.origin || '*'); res.setHeader('Access-Control-Allow-Credentials', 'true'); next(); });`],
    ['cors({ origin: true, credentials: true })', `app.use(cors({ origin: true, credentials: true }));`],
    ['cors origin callback accepting everything with credentials', `app.use(cors({ credentials: true, origin: (origin, cb) => cb(null, true) }));`],
    ['origin: req.header("Origin") with credentials', `app.use((req, res, next) => cors({ origin: req.header('Origin'), credentials: true })(req, res, next));`],
    ['headers object with a reflected origin', `export function GET(request) { const origin = request.headers.get('origin'); return new Response('x', { headers: { 'Access-Control-Allow-Origin': origin, 'Access-Control-Allow-Credentials': 'true' } }); }`],
  ])('critical: %s', (_n, src) => {
    expect(run(src)).toEqual(['cors-reflected-origin:critical']);
  });

  it.each([
    ['reflection without credentials', `app.use((req, res, next) => { res.header('Access-Control-Allow-Origin', req.headers.origin); next(); });`],
    ['cors({ origin: true }) without credentials', `app.use(cors({ origin: true }));`],
  ])('warning: %s', (_n, src) => {
    expect(run(src)).toEqual(['cors-reflected-origin:warning']);
  });

  it.each([
    ['allowlist before setting the header', `const ALLOWED = ['https://app.example.com'];\napp.use((req, res, next) => { const origin = req.headers.origin; if (ALLOWED.includes(origin)) { res.setHeader('Access-Control-Allow-Origin', origin); res.setHeader('Access-Control-Allow-Credentials', 'true'); } next(); });`],
    ['cors with an allowlist callback', `const allowed = new Set(['https://a.example.com']);\napp.use(cors({ credentials: true, origin: (origin, cb) => { if (!origin || allowed.has(origin)) return cb(null, true); cb(new Error('no')); } }));`],
    ['cors with a constant origin', `app.use(cors({ origin: 'https://app.example.com', credentials: true }));`],
    ['cors with an origin array', `app.use(cors({ origin: ['https://a.example.com'], credentials: true }));`],
    ['wildcard is the cors-wildcard rule, not this one', `res.setHeader('Access-Control-Allow-Origin', '*');`],
    ['only a comment or string', `// res.setHeader('Access-Control-Allow-Origin', req.headers.origin)\nconst s = "cors({ origin: true })";`],
    ['regex origin allowlist', `const re = /^https:\\/\\/app\\.example\\.com$/;\napp.use((req, res, next) => { const o = req.headers.origin; if (re.test(o)) res.setHeader('Access-Control-Allow-Origin', o); next(); });`],
  ])('no finding: %s', (_n, src) => {
    expect(run(src)).toEqual([]);
  });
});
