import { neutralisePassThrough } from '../src/parser/passThrough';

const APP = "const { requireAuth } = require('./mw');\napp.use(requireAuth);\n";

/** True when `requireAuth` defined by `body` is still read as a guard. */
function stillGuard(body: string, extra: Record<string, string> = {}): boolean {
  const out = neutralisePassThrough(new Map([['app.js', APP], ['mw.js', body], ...Object.entries(extra)]));
  return out.get('app.js') === APP;
}

const mw = (body: string, head = 'req, res, next'): string => `exports.requireAuth = (${head}) => { ${body} };`;

describe('pass-through middleware', () => {
  it.each([
    ['logs a condition', mw('if (req.user) console.log("in"); next();')],
    ['records the user', mw('req.user = req.cookies.u; res.locals.a = 1; res.cookie("a", "b"); next();')],
    ['records a token reported through a callback', mw('const token = req.headers.a; if (token) jwt.verify(token, KEY, (err, data) => { if (!err) { store.put(token, data); res.cookie("t", token); } }); next();')],
    ['returns next()', mw('track(); return next();')],
  ])('is not a guard when it %s', (_name, body) => {
    expect(stillGuard(body)).toBe(false);
  });

  it.each([
    ['is a stub that only calls next', mw('next();')],
    ['is a stub that logs and calls next', mw('console.log("TODO auth"); next();')],
    ['fakes a user without looking at anything', mw('req.user = { id: 1 }; next();')],
    ['answers', mw('if (!req.user) return res.sendStatus(401); next();')],
    ['answers without return', mw('if (!req.user) { res.status(401).end(); } else { next(); }')],
    ['sets a status code', mw('if (!req.user) res.statusCode = 401; next();')],
    ['chains off a decorator', mw('res.cookie("a", "b").redirect("/login"); next();')],
    ['passes an error on', mw('if (!req.user) return next(new Error("no")); next();')],
    ['returns early', mw('if (!req.user) return; next();')],
    ['never calls next unconditionally', mw('if (req.user) next();')],
    ['throws', mw('if (!req.user) throw new Error("no"); next();')],
    ['verifies synchronously', mw('req.user = jwt.verify(req.headers.authorization, KEY); next();')],
    ['hands the request to unknown code', mw('loadThing(req); next();')],
    ['hands res to a helper', mw('deny(res); next();')],
    ['hands next to a helper', mw('limit(next); next();')],
    ['aliases res', mw('const r = res; r.status(401); next();')],
    ['reaches res through req', mw('req.res.sendStatus(401); next();')],
    ['hands a header value to unknown code', mw('const token = req.headers.authorization; strictDecode(token); next();')],
    ['hands a destructured value to unknown code', mw('const { authorization } = req.headers; const t = authorization; sessions.open(t); next();')],
    ['hands a looked-up value to unknown code', mw('const id = req.get("x-id"); store.find(id).then((u) => mustExist2(u)); next();')],
    ['throws in an error-first callback', mw('lib.verify(req.headers.a, KEY, (err) => { if (err) throw err; }); next();')],
    ['has another signature', mw('await next();', 'c, next')],
    ['is not in the project', "module.exports.requireAuth = require('some-auth-package');"],
  ])('stays a guard when it %s', (_name, body) => {
    expect(stillGuard(body)).toBe(true);
  });

  it('follows the request into a helper in another file', () => {
    const body = "const { look } = require('./helper');\n" + mw('look(req); next();');
    expect(stillGuard(body, { 'helper.js': 'exports.look = (r) => { r.seen = true; };' })).toBe(false);
    expect(stillGuard(body, { 'helper.js': 'exports.look = (r) => { if (!r.user) throw new Error("no"); };' })).toBe(true);
  });

  it('keeps a guard whose helper answers or drops the request through it', () => {
    const body = "const { look } = require('./helper');\n" + mw('look(req); next();');
    expect(stillGuard(body, { 'helper.js': 'exports.look = (r) => { if (!r.user) r.res.sendStatus(401); };' })).toBe(true);
    expect(stillGuard(body, { 'helper.js': 'exports.look = (r) => { if (!r.user) r.destroy(); };' })).toBe(true);
  });

  it('keeps line numbers and offsets', () => {
    const out = neutralisePassThrough(new Map([['app.js', APP], ['mw.js', mw('track(); next();')]])).get('app.js')!;
    expect(out).toHaveLength(APP.length);
    expect(out.split('\n')).toHaveLength(APP.split('\n').length);
  });
});
