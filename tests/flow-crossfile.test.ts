import { crossFileFindings } from '../src/analysis/flow/crossFile';

const run = (files: Record<string, string>, over: Partial<{ tsconfig: string; mongo: boolean; sanitized: boolean }> = {}) =>
  crossFileFindings(new Map(Object.entries(files)), { mongo: true, sanitized: false, ...over });
const ids = (files: Record<string, string>, over = {}) => run(files, over).map((f) => `${f.rule}:${f.severity}@${f.file}:${f.line}`);

describe('cross-file ssrf', () => {
  const helper = `export async function fetchUrl(target) { const r = await fetch(target); return r.text(); }`;
  const route = (call: string) => `import { fetchUrl } from '../lib/http';\nexport function handler(req, res) {\n  ${call}\n}`;

  it('tp: request value passed to a helper that fetches it', () => {
    const out = run({ 'lib/http.js': helper, 'routes/a.js': route('fetchUrl(req.query.url).then((t) => res.send(t));') });
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ rule: 'ssrf', severity: 'critical', file: 'routes/a.js', line: 3, crossFile: true });
    expect(out[0]!.related).toEqual([{ file: 'lib/http.js', line: 1, note: 'url-fetch sink in fetchUrl' }]);
    expect(out[0]!.description).toContain('`fetchUrl` in `lib/http.js:1`');
    expect(out[0]!.description).toContain('fetches it as a URL');
    expect(out[0]!.evidence).toContain('fetchUrl(req.query.url)');
  });
  it('tp: via a local variable, a default export and a namespace import', () => {
    expect(ids({ 'lib/http.js': `export default function (u) { return fetch(u); }`, 'r.js': `import get from './lib/http';\nexport function h(req) { const u = req.body.u; return get(u); }` })).toEqual(['ssrf:critical@r.js:2']);
    expect(ids({ 'lib/http.js': helper, 'r.js': `import * as http from './lib/http';\nexport function h(req) { return http.fetchUrl(req.query.u); }` })).toEqual(['ssrf:critical@r.js:2']);
  });
  it('tp: CommonJS require of module.exports = { f }', () => {
    expect(ids({ 'lib/http.js': `function fetchUrl(t) { return fetch(t); }\nmodule.exports = { fetchUrl };`, 'r.js': `const { fetchUrl } = require('./lib/http');\napp.get('/x', (req, res) => { fetchUrl(req.query.u); });` })).toEqual(['ssrf:critical@r.js:2']);
  });
  it('tn: helper has an allowlist guard', () => {
    const guarded = `const ALLOWED = ['api.example.com'];\nexport async function fetchUrl(target) { if (!ALLOWED.includes(new URL(target).hostname)) throw new Error('blocked'); return fetch(target); }`;
    expect(run({ 'lib/http.js': guarded, 'routes/a.js': route('fetchUrl(req.query.url);') })).toEqual([]);
  });
  it('tn: caller validates the value before the call', () => {
    expect(run({ 'lib/http.js': helper, 'routes/a.js': route(`if (new URL(req.query.url).hostname !== 'api.example.com') return res.sendStatus(400);\n  fetchUrl(req.query.url);`) })).toEqual([]);
  });
  it('tn: caller casts the value', () => {
    expect(run({ 'lib/http.js': `export const getItem = (id) => fetch(id);`, 'r.js': `import { getItem } from './lib/http';\nexport function h(req) { return getItem(Number(req.query.id)); }` })).toEqual([]);
  });
  it('tn: helper param never reaches the sink', () => {
    expect(run({ 'lib/http.js': `export async function f(label, other) { console.log(label); return fetch('https://api.example.com/' + encodeURIComponent(other)); }`, 'r.js': `import { f } from './lib/http';\nexport function h(req) { return f(req.query.label, req.query.o); }` })).toEqual([]);
  });
  it('tn: the argument is a constant, or only the path of a constant origin is user-controlled', () => {
    expect(run({ 'lib/http.js': helper, 'routes/a.js': route(`fetchUrl('https://api.example.com/health');`) })).toEqual([]);
    expect(run({ 'lib/http.js': helper, 'routes/a.js': route('fetchUrl(`https://api.example.com/items/${req.query.id}`);') })).toEqual([]);
  });
  it('tn: bare package import has no summary', () => {
    expect(run({ 'r.js': `import { fetchUrl } from 'some-package';\nexport function h(req) { return fetchUrl(req.query.u); }` })).toEqual([]);
  });
  it('tn: two-level chain is not followed (one level only, by design)', () => {
    const files = {
      'lib/a.js': `import { inner } from './b';\nexport function outer(u) { return inner(u); }`,
      'lib/b.js': `export function inner(u) { return fetch(u); }`,
      'r.js': `import { outer } from './lib/a';\nexport function h(req) { return outer(req.query.u); }`,
    };
    // outer -> inner is helper-to-helper: no summary for `outer`, so nothing at the route. inner called directly would fire.
    expect(ids(files)).toEqual([]);
    expect(ids({ ...files, 'r2.js': `import { inner } from './lib/b';\nexport function h(req) { return inner(req.query.u); }` })).toEqual(['ssrf:critical@r2.js:2']);
  });
  it('tn: the helper reads the request itself (same-file rule owns it)', () => {
    expect(run({ 'lib/http.js': `export function f(req) { return fetch(req.query.url); }`, 'r.js': `import { f } from './lib/http';\nexport function h(req) { return f(req); }` })).toEqual([]);
  });
  it('resolves tsconfig path aliases', () => {
    const files = { 'src/lib/http.ts': helper, 'src/app/api/route.ts': `import { fetchUrl } from '@/lib/http';\nexport async function GET(req: Request) { const u = new URL(req.url).searchParams.get('u'); return fetchUrl(u); }` };
    expect(ids(files)).toEqual([]);
    expect(ids(files, { tsconfig: '{ "compilerOptions": { "paths": { "@/*": ["./src/*"] } } }' })).toEqual(['ssrf:critical@src/app/api/route.ts:2']);
  });
});

describe('cross-file open-redirect', () => {
  const helper = `export function sendTo(res, dest) { res.redirect(dest); }`;
  const route = (call: string) => `import { sendTo } from '../lib/nav';\napp.get('/go', (req, res) => {\n  ${call}\n});`;

  it('tp: request value is the redirect target', () => {
    const out = run({ 'lib/nav.js': helper, 'routes/go.js': route('sendTo(res, req.query.next);') });
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ rule: 'open-redirect', severity: 'critical', file: 'routes/go.js', line: 3, crossFile: true });
    expect(out[0]!.related![0]).toMatchObject({ file: 'lib/nav.js', line: 1 });
    expect(out[0]!.description).toContain('redirects to it');
  });
  it('tp: warning when the helper only has a bypassable check', () => {
    const weak = `export function sendTo(res, dest) { if (dest.startsWith('/')) res.redirect(dest); }`;
    expect(ids({ 'lib/nav.js': weak, 'routes/go.js': route('sendTo(res, req.query.next);') })).toEqual(['open-redirect:warning@routes/go.js:3']);
  });
  it('tn: helper requires a relative path', () => {
    const safe = `export function sendTo(res, dest) { if (!/^\\/(?!\\/)/.test(dest)) return res.redirect('/'); res.redirect(dest); }`;
    expect(run({ 'lib/nav.js': safe, 'routes/go.js': route('sendTo(res, req.query.next);') })).toEqual([]);
  });
  it('tn: helper uses an allowlist map', () => {
    const safe = `const DEST = { home: '/', docs: '/docs' };\nexport function sendTo(res, key) { res.redirect(DEST[key] || '/'); }`;
    expect(run({ 'lib/nav.js': safe, 'routes/go.js': route('sendTo(res, req.query.next);') })).toEqual([]);
  });
  it('tn: constant target; caller cast; param unused', () => {
    expect(run({ 'lib/nav.js': helper, 'routes/go.js': route(`sendTo(res, '/dashboard');`) })).toEqual([]);
    expect(run({ 'lib/nav.js': helper, 'routes/go.js': route('sendTo(res, String(Number(req.query.next)));') })).toEqual([]);
    expect(run({ 'lib/nav.js': `export function sendTo(res, dest) { res.redirect('/home'); }`, 'routes/go.js': route('sendTo(res, req.query.next);') })).toEqual([]);
  });
  it('tn: caller checks the value first', () => {
    expect(run({ 'lib/nav.js': helper, 'routes/go.js': route(`if (!['/a', '/b'].includes(req.query.next)) return res.sendStatus(400);\n  sendTo(res, req.query.next);`) })).toEqual([]);
  });
});

describe('cross-file nosql-injection', () => {
  const dao = `function UserDAO(db) {\n  const usersCol = db.collection('users');\n  this.byName = function (userName, cb) {\n    usersCol.findOne({ userName: userName }, cb);\n  };\n  this.byId = (id, cb) => usersCol.findOne({ _id: parseInt(id) }, cb);\n}\nmodule.exports = { UserDAO };`;
  const route = (call: string) => `const { UserDAO } = require('../data/dao');\nfunction Sessions(db) {\n  const dao = new UserDAO(db);\n  this.login = (req, res) => {\n    const { userName } = req.body;\n    ${call}\n  };\n}\nmodule.exports = Sessions;`;

  it('tp: NodeGoat shape (constructor DAO, instance method, destructured body)', () => {
    const out = run({ 'data/dao.js': dao, 'routes/session.js': route('dao.byName(userName, (e, u) => res.json(u));') });
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ rule: 'nosql-injection', severity: 'warning', file: 'routes/session.js', line: 6, crossFile: true });
    expect(out[0]!.related).toEqual([{ file: 'data/dao.js', line: 4, note: 'nosql-filter sink in UserDAO.byName' }]);
    expect(out[0]!.description).toContain('uses it in a MongoDB filter');
  });
  it('tp: class method and exported object', () => {
    expect(ids({ 'models/user.js': `import User from './schema';\nexport const users = { find(email) { return User.findOne({ email }); } };`, 'r.js': `import { users } from './models/user';\napp.post('/l', async (req, res) => { res.json(await users.find(req.body.email)); });` })).toEqual(['nosql-injection:warning@r.js:2']);
    expect(ids({ 'models/repo.js': `import User from './schema';\nexport class Repo { byEmail(e) { return User.findOne({ email: e }); } }`, 'r.js': `import { Repo } from './models/repo';\nconst repo = new Repo();\napp.post('/l', async (req, res) => { res.json(await repo.byEmail(req.body.email)); });` })).toEqual(['nosql-injection:warning@r.js:3']);
  });
  it('tn: caller casts to string/number, or the id is a route param (always a string)', () => {
    expect(run({ 'data/dao.js': dao, 'routes/session.js': route('dao.byName(String(userName), cb);') })).toEqual([]);
    expect(run({ 'data/dao.js': dao, 'routes/session.js': route('dao.byName(req.params.name, cb);') })).toEqual([]);
  });
  it('tn: caller does a typeof check', () => {
    expect(run({ 'data/dao.js': dao, 'routes/session.js': route(`if (typeof userName !== 'string') return res.sendStatus(400);\n    dao.byName(userName, cb);`) })).toEqual([]);
  });
  it('tn: helper casts, or the param is not in the filter', () => {
    expect(run({ 'data/dao.js': dao, 'routes/session.js': route('dao.byId(userName, cb);') })).toEqual([]);
    expect(run({ 'data/dao.js': `module.exports.f = (x, cb) => { console.log(x); users.findOne({ a: 1 }, cb); };`, 'r.js': `const { f } = require('./data/dao');\napp.post('/', (req, res) => { f(req.body.x, cb); });` })).toEqual([]);
  });
  it('tn: project sanitizes with express-mongo-sanitize, or does not use MongoDB', () => {
    expect(run({ 'data/dao.js': dao, 'routes/session.js': route('dao.byName(userName, cb);') }, { sanitized: true })).toEqual([]);
    expect(run({ 'data/dao.js': dao, 'routes/session.js': route('dao.byName(userName, cb);') }, { mongo: false })).toEqual([]);
  });
  it('tn: the helper reads the request itself', () => {
    expect(run({ 'data/dao.js': `exports.find = (req) => Users.findOne({ email: req.body.email });`, 'r.js': `const { find } = require('./data/dao');\napp.post('/', (req, res) => find(req));` })).toEqual([]);
  });
});

describe('cross-file llm-output-to-sink', () => {
  const llm = `import OpenAI from 'openai';\nimport { runShell, render } from './lib/exec';\nconst client = new OpenAI();\nexport async function ask(prompt: string) {\n  const r = await client.chat.completions.create({ model: 'x', messages: [{ role: 'user', content: prompt }] });\n  const text = r.choices[0].message.content;\n  CALL\n}`;
  const exec = `import { exec } from 'node:child_process';\nexport function runShell(cmd) { exec(cmd); }\nexport function render(el, html) { el.innerHTML = html; }\nexport function safeRun(cmd) { if (!['ls'].includes(cmd)) return; exec(cmd); }`;

  it('tp: model output passed to a helper that runs it as a command', () => {
    const out = run({ 'lib/exec.ts': exec, 'ask.ts': llm.replace('CALL', 'runShell(text);') });
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ rule: 'llm-output-to-sink', file: 'ask.ts', line: 7, crossFile: true });
    expect(out[0]!.related).toEqual([{ file: 'lib/exec.ts', line: 2, note: 'exec sink in runShell' }]);
    expect(out[0]!.description).toContain('runs it as a shell command');
  });
  it('tp: model output inserted as HTML by a helper', () => {
    expect(ids({ 'lib/exec.ts': exec, 'ask.ts': llm.replace('CALL', 'render(document.body, text);') })).toEqual([expect.stringMatching(/^llm-output-to-sink:\w+@ask\.ts:7$/)]);
  });
  it('tp: model output used as a SQL statement by a helper', () => {
    const sqlHelper = `export function runQuery(q) { return db.query(q); }`;
    expect(ids({ 'lib/db.ts': sqlHelper, 'ask.ts': llm.replace('CALL', 'runQuery(text);').replace('runShell, render', 'runQuery').replace('./lib/exec', './lib/db') })).toEqual([expect.stringMatching(/^llm-output-to-sink:\w+@ask\.ts:7$/)]);
  });
  it('tn: helper has a validation guard (same rule as the same-file check: SQL with a visible allowlist/regex check)', () => {
    const guarded = `export function runQuery(q) { if (!/^select\\s/i.test(q)) throw new Error('read only'); return db.query(q); }`;
    expect(run({ 'lib/db.ts': guarded, 'ask.ts': llm.replace('CALL', 'runQuery(text);').replace('runShell, render', 'runQuery').replace('./lib/exec', './lib/db') })).toEqual([]);
  });
  it('tn: argument is a constant or plain user input (not model output)', () => {
    expect(run({ 'lib/exec.ts': exec, 'ask.ts': llm.replace('CALL', `runShell('ls');`) })).toEqual([]);
    expect(run({ 'lib/exec.ts': exec, 'ask.ts': llm.replace('CALL', 'runShell(prompt);') })).toEqual([]);
  });
  it('tn: the caller file does not use an LLM', () => {
    expect(run({ 'lib/exec.ts': exec, 'r.ts': `import { runShell } from './lib/exec';\nexport function h(text: string) { runShell(text); }` })).toEqual([]);
  });
});

describe('cross-file server-action-no-auth', () => {
  const writer = `import { db } from './client';\nexport async function saveNote(id, text) { await db.notes.update({ id }, { text }); }`;
  const auth = `import { db } from './client';\nexport async function saveNote(id, text) { const user = await getUser(); if (!user) throw new Error('no'); await db.notes.update({ id, owner: user.id }, { text }); }`;
  const action = (body: string) => `'use server';\nimport { saveNote } from '../lib/notes';\nexport async function updateNote(id, text) {\n  ${body}\n}`;

  it('tp: an action without auth calls a helper that writes', () => {
    const out = run({ 'lib/notes.ts': writer, 'app/actions.ts': action('await saveNote(id, text);') });
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({ rule: 'server-action-no-auth', severity: 'warning', file: 'app/actions.ts', line: 4, crossFile: true });
    expect(out[0]!.related).toEqual([{ file: 'lib/notes.ts', line: 2, note: 'db-write in saveNote' }]);
  });
  it('tp: function-level directive', () => {
    const src = `import { saveNote } from '../lib/notes';\nexport function Form() {\n  async function go(id, text) {\n    'use server';\n    await saveNote(id, text);\n  }\n  return null;\n}`;
    expect(ids({ 'lib/notes.ts': writer, 'app/form.tsx': src })).toEqual(['server-action-no-auth:warning@app/form.tsx:5']);
  });
  it('tn: the action checks who is calling', () => {
    expect(run({ 'lib/notes.ts': writer, 'app/actions.ts': action('const session = await auth();\n  if (!session) throw new Error("no");\n  await saveNote(id, text);') })).toEqual([]);
  });
  it('tn: the helper checks the user itself', () => {
    expect(run({ 'lib/notes.ts': auth, 'app/actions.ts': action('await saveNote(id, text);') })).toEqual([]);
  });
  it('tn: public action names (login, signup, contact...)', () => {
    expect(run({ 'lib/notes.ts': writer, 'app/actions.ts': action('await saveNote(id, text);').replace('updateNote', 'submitContact') })).toEqual([]);
  });
  it('tn: the action writes itself (same-file rule owns it)', () => {
    expect(run({ 'lib/notes.ts': writer, 'app/actions.ts': action('await db.notes.update({ id }, { text });\n  await saveNote(id, text);') })).toEqual([]);
  });
  it('tn: not a server action file', () => {
    expect(run({ 'lib/notes.ts': writer, 'app/util.ts': action('await saveNote(id, text);').replace("'use server';\n", '') })).toEqual([]);
  });
  it('tn: helper in a use-server file is itself an action (its own finding), not a helper', () => {
    expect(run({ 'lib/notes.ts': `'use server';\n${writer}`, 'app/actions.ts': action('await saveNote(id, text);') })).toEqual([]);
  });
});

describe('cross-file: general behaviour', () => {
  it('emits one finding per (call line, rule)', () => {
    const files = { 'lib/h.js': `export function a(u) { return fetch(u); }\nexport function b(u) { return fetch(u); }`, 'r.js': `import { a, b } from './lib/h';\nexport function h(req) { a(req.query.u); b(req.query.v); }` };
    expect(run(files)).toHaveLength(1);
  });
  it('never throws on unparsable files and ignores non-JS files', () => {
    expect(run({ 'a.js': 'import { x } from "./b"; x(req.body.y', 'b.js': 'export function x(', 'notes.md': 'import { x } from "./b"' })).toEqual([]);
  });
  it('does not touch the same-file rules: a helper called with a constant yields nothing', () => {
    expect(run({ 'lib/h.js': `export function a(u) { return fetch(u); }`, 'r.js': `import { a } from './lib/h';\na('https://x.test');` })).toEqual([]);
  });
});
