import { summarizeModule } from '../src/analysis/flow/summaries';

const body = (p = 'u') => `{ return fetch(${p}); }`;
const keys = (src: string) => [...summarizeModule('lib/h.js', src).keys()].sort();
const kinds = (src: string, path: string, i = 0) => (summarizeModule('lib/h.js', src).get(path)?.params.get(i) ?? []).map((s) => s.kind);

describe('flow summaries: export forms', () => {
  it.each([
    ['export function', `export function f(u) ${body()}`, 'f'],
    ['export async function (server action)', `'use server';\nexport async function f(u) ${body()}`, 'f'],
    ['export const arrow', `export const f = (u) => fetch(u);`, 'f'],
    ['export const function expression', `export const f = async function (u) ${body()};`, 'f'],
    ['export default function', `export default function (u) ${body()}`, 'default'],
    ['export default named function', `export default function f(u) ${body()}`, 'default'],
    ['export default identifier', `function f(u) ${body()}\nexport default f;`, 'default'],
    ['export { f }', `function f(u) ${body()}\nexport { f };`, 'f'],
    ['export { f as g }', `function f(u) ${body()}\nexport { f as g };`, 'g'],
    ['module.exports = { f }', `function f(u) ${body()}\nmodule.exports = { f };`, 'f'],
    ['module.exports = { f: function }', `module.exports = { f: function (u) ${body()} };`, 'f'],
    ['module.exports = { f() {} }', `module.exports = { f(u) ${body()} };`, 'f'],
    ['module.exports.f =', `module.exports.f = function (u) ${body()};`, 'f'],
    ['exports.f =', `exports.f = (u) => fetch(u);`, 'f'],
    ['exports.f = identifier', `function g(u) ${body()}\nexports.f = g;`, 'f'],
    ['module.exports = f', `function f(u) ${body()}\nmodule.exports = f;`, 'default'],
    ['module.exports = function', `module.exports = function (u) ${body()};`, 'default'],
  ])('%s', (_n, src, path) => {
    expect(keys(src)).toEqual([path]);
    expect(kinds(src, path)).toEqual(['url-fetch']);
  });

  it('constructor function with `this.m = function` (NodeGoat DAO style)', () => {
    const src = `function UserDAO(db) {\n  const col = db.collection('users');\n  this.getByName = function (name, cb) { col.findOne({ userName: name }, cb); };\n  this.byId = (id, cb) => { col.findOne({ _id: parseInt(id) }, cb); };\n}\nmodule.exports = { UserDAO };`;
    const s = summarizeModule('data/dao.js', src);
    expect([...s.keys()]).toEqual(['UserDAO.getByName']);
    expect(s.get('UserDAO.getByName')!.params.get(0)![0]).toMatchObject({ kind: 'nosql-filter', line: 3 });
  });

  it('constructor function: this.m = localFunction and prototype assignment', () => {
    const src = `function Api() {\n  function go(u) { return fetch(u); }\n  this.go = go;\n}\nApi.prototype.later = function (u) { return fetch(u); };\nApi.stat = (u) => fetch(u);\nexports.Api = Api;`;
    expect(keys(src)).toEqual(['Api.go', 'Api.later', 'Api.stat']);
  });

  it('class methods (instance and static) of an exported class', () => {
    const src = `export class Client {\n  get(u) { return fetch(u); }\n  static of(u) { return fetch(u); }\n  safe(u) { return fetch('https://api.x.com/' + encodeURIComponent(u)); }\n}`;
    expect(keys(src)).toEqual(['Client.get', 'Client.of']);
  });

  it('properties of an exported object literal, and default-exported objects', () => {
    expect(keys(`export const api = { get(u) { return fetch(u); }, post: (u) => fetch(u), n: 1 };`)).toEqual(['api.get', 'api.post']);
    expect(keys(`function h(u) { return fetch(u); }\nexport default { run: h };`)).toEqual(['default.run']);
    expect(keys(`const o = { run(u) { return fetch(u); } };\nmodule.exports = o;`)).toEqual(['default.run']);
  });

  it('non-exported functions get no summary', () => {
    expect(keys(`function f(u) { return fetch(u); }\nexport function g() { return 1; }`)).toEqual([]);
  });

  it('records one entry per parameter and destructured names of a pattern param', () => {
    const src = `export function f(a, { target }, c) { return fetch(target); }`;
    expect(kinds(src, 'f', 0)).toEqual([]);
    expect(kinds(src, 'f', 1)).toEqual(['url-fetch']);
    expect(kinds(src, 'f', 2)).toEqual([]);
  });
});

describe('flow summaries: sink kinds and guards', () => {
  it('redirect', () => {
    expect(kinds(`export function go(res, to) { res.redirect(to); }`, 'go', 1)).toEqual(['redirect']);
  });
  it('nosql filter value, whole filter', () => {
    expect(kinds(`export function f(email) { return User.findOne({ email }); }`, 'f')).toEqual(['nosql-filter']);
    expect(kinds(`export function f(q) { return User.find(q); }`, 'f')).toEqual(['nosql-filter']);
  });
  it('db write regardless of params, only without an auth check', () => {
    const w = summarizeModule('lib/db.js', `export async function bump() { await db.counters.update({ id: 1 }, { n: 2 }); }`);
    expect(w.get('bump')?.writes?.line).toBe(1);
    const a = summarizeModule('lib/db.js', `export async function bump() { const user = await getUser(); await db.counters.update({ id: user.id }, { n: 2 }); }`);
    expect(a.has('bump')).toBe(false);
  });
  it('llm sink kinds: html, exec, eval, sql', () => {
    const src = `import { exec } from 'node:child_process';\nexport function h(el, html) { el.innerHTML = html; }\nexport function x(cmd) { exec(cmd); }\nexport function e(code) { eval(code); }\nexport function q(sqlText) { return db.query(sqlText); }`;
    expect(kinds(src, 'h', 1)).toEqual(['html']);
    expect(kinds(src, 'x')).toEqual(['exec']);
    expect(kinds(src, 'e')).toEqual(['eval']);
    expect(kinds(src, 'q')).toEqual(['sql']);
  });

  it.each([
    ['an allowlist guard in the helper', `const OK = ['api.x.com'];\nexport function f(u) { if (!OK.includes(new URL(u).hostname)) throw new Error('no'); return fetch(u); }`],
    ['the parameter never reaches the sink', `export function f(u, other) { return fetch('https://api.x.com/' + encodeURIComponent(other)); }`],
    ['a cast inside the helper', `export function f(id) { return User.findOne({ id: Number(id) }); }`],
    ['a constant origin with only a path interpolated', 'export function f(id) { return fetch(`https://api.x.com/items/${id}`); }'],
  ])('no summary: %s', (_n, src) => {
    expect(summarizeModule('lib/h.js', src).get('f')?.params.size ?? 0).toBe(0);
  });

  it('does not duplicate a sink the helper already reports on its own (it reads req itself)', () => {
    const src = `export function f(req, u) { return fetch(req.query.target); }`;
    expect(kinds(src, 'f', 1)).toEqual([]);
  });

  it('never throws on unparsable input and skips huge files', () => {
    expect(summarizeModule('lib/h.js', 'export function f( {{{ ')).toBeInstanceOf(Map);
    expect(summarizeModule('lib/h.js', 'x'.repeat(400 * 1024)).size).toBe(0);
    expect(summarizeModule('lib/readme.md', 'export function f(u) { return fetch(u); }').size).toBe(0);
  });
});
