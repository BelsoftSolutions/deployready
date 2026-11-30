import { scanRules } from './w1c-helper';

const sql = (src: string, file = 'src/models/list.js') => scanRules({ [file]: src }, ['sql-injection']);
const ev = (src: string, file = 'src/lib/x.ts') => scanRules({ [file]: src }, ['eval-usage']);
const py = (src: string, file = 'worker/agent.py') => scanRules({ [file]: src }, ['py-eval-exec', 'py-sql-fstring', 'py-insecure-random']);

describe('w1c item 3: sql-injection allowlist guard', () => {
  it('ORDER BY column checked against a literal allowlist is not tainted', async () => {
    expect(
      await sql(`const ALLOWED_SORT = ['name', 'created_at'];
async function list(req) {
  const sortBy = req.query.sortBy;
  if (!ALLOWED_SORT.includes(sortBy)) throw new Error('bad');
  return db.query(\`SELECT * FROM users ORDER BY \${sortBy}\`);
}`),
    ).toEqual([]);
  });
  it('a column picked through a literal map or a ternary chain is not tainted', async () => {
    expect(
      await sql(`const COLS = { name: 'u.name', date: 'u.created_at' };
async function list(req) {
  const sortColumn = COLS[req.query.sortBy] || 'u.created_at';
  const dir = req.query.order === 'desc' ? 'DESC' : 'ASC';
  return db.query(\`SELECT * FROM users u ORDER BY \${sortColumn} \${dir}\`);
}`),
    ).toEqual([]);
  });
  it('Object.keys(map).includes guard works', async () => {
    expect(
      await sql(`const MAP = { name: 'name', date: 'created_at' };
async function list(req) {
  const sortBy = req.query.sortBy;
  if (!Object.keys(MAP).includes(sortBy)) return [];
  return db.query(\`SELECT * FROM users ORDER BY \${sortBy}\`);
}`),
    ).toEqual([]);
  });
  it('still fires for an unvalidated req.query.sortBy', async () => {
    expect(
      await sql(`async function list(req) {
  const sortBy = req.query.sortBy;
  return db.query(\`SELECT * FROM users ORDER BY \${sortBy}\`);
}`),
    ).toEqual(['sql-injection:critical']);
  });
  it('still fires when only another variable is allowlisted', async () => {
    expect(
      await sql(`const ALLOWED = ['a', 'b'];
async function list(req) {
  const dir = ALLOWED.includes(req.query.d) ? req.query.d : 'a';
  const id = req.params.id;
  return db.query(\`SELECT * FROM t WHERE id = \${id}\`);
}`),
    ).toEqual(['sql-injection:critical']);
  });
});

describe('w1c item 4: eval / new Function over constants', () => {
  it('new Function over a constant string or a literal-only const is not reported', async () => {
    expect(await ev("const code = 'return 1 + 1';\nexport const f = new Function('exports', code);")).toEqual([]);
    expect(await ev('export const f = new Function(`return 42`);')).toEqual([]);
    expect(await ev("export const g = eval('1 + 1');")).toEqual([]);
  });
  it('a const built only from literals is constant', async () => {
    expect(await ev("const code = `\n  var x = 1;\n  exports.y = x;\n`;\nexport const f = new Function('exports', code);")).toEqual([]);
  });
  it('is info in build scripts', async () => {
    expect(await ev("const src = readFileSync(file, 'utf8');\nnew Function(...Object.keys(ctx), src)(...Object.values(ctx));", 'scripts/check.mjs')).toEqual(['eval-usage:info']);
  });
  it('still fires on eval of request data', async () => {
    expect(await ev('export function h(req, res) { return eval(req.body.expr); }', 'api/calc.ts')).toEqual(['eval-usage:critical']);
    expect(await ev('export function h(code: string) { return new Function(code)(); }', 'src/lib/run.ts')).toEqual(['eval-usage:critical']);
  });
  it('python exec of the project own source is info; of request or LLM text stays critical', async () => {
    expect(await py("def load(path):\n    src = open(path).read()\n    exec(compile(src, path, 'exec'), mod.__dict__)\n")).toEqual(['py-eval-exec:info']);
    expect(await py("def run(request):\n    code = request.json['code']\n    exec(code)\n", 'api/run.py')).toEqual(['py-eval-exec:critical']);
    expect(await py("def run(llm):\n    out = llm.complete('write code')\n    exec(out)\n")).toEqual(['py-eval-exec:critical']);
  });
});

describe('w1c item 5: warning strata', () => {
  const cmd = (src: string, file: string) => scanRules({ [file]: src }, ['command-injection']);
  it('command-injection: build / release scripts with maintainer values are info; request data stays', async () => {
    expect(await cmd("import { execSync } from 'node:child_process';\nconst tag = process.argv[2];\nexecSync(`gh release view ${tag}`);\n", 'scripts/release.mjs')).toEqual(['command-injection:info']);
    expect(await cmd("import { execSync } from 'node:child_process';\nconst tag = process.env.TAG;\nexecSync(`git tag ${tag}`);\n", 'make-release.mjs')).toEqual(['command-injection:info']);
    expect(await cmd("const { execSync } = require('child_process');\napp.get('/x', (req, res) => { execSync(`ls ${req.query.dir}`); res.end(); });\n", 'server/app.js')).toEqual(['command-injection:critical']);
    expect(await cmd("const { execSync } = require('child_process');\nexecSync(`convert ${req.body.file} out.png`);\n", 'scripts/handler.js')).toEqual(['command-injection:warning']);
  });

  const cors = (src: string, file = 'api/_lib/cors.ts') => scanRules({ [file]: src }, ['cors-wildcard']);
  it('cors-wildcard: only credentials next to the wildcard keep the warning', async () => {
    const guarded = `export function cors(req, res) {\n  const origin = req.headers.origin;\n  if (origin && ALLOWED.has(origin)) {\n    res.setHeader("Access-Control-Allow-Origin", origin);\n    res.setHeader("Access-Control-Allow-Credentials", "true");\n  } else {\n    // anonymous bearer-token use, never with credentials\n    res.setHeader("Access-Control-Allow-Origin", "*");\n  }\n}\n`;
    expect(await cors(guarded)).toEqual(['cors-wildcard:info']);
    expect(await cors('res.setHeader("Access-Control-Allow-Origin", "*");\nres.setHeader("Access-Control-Allow-Credentials", "true");\n', 'server/api.ts')).toEqual(['cors-wildcard:warning']);
    expect(await cors('const sess = req.cookies.sid;\nres.setHeader("Access-Control-Allow-Origin", "*");\n', 'server/api.ts')).toEqual(['cors-wildcard:warning']);
  });

  const rnd = (src: string, file = 'lib/auth.ts') => scanRules({ [file]: src }, ['insecure-random', 'py-insecure-random']);
  it('insecure-random: dev-only fallbacks, cache keys and scraper tokens are info; real tokens stay warning', async () => {
    expect(await rnd("// Dev-only fallback, regenerated on each server start.\nconst _DEV_SECRET = `dev-${Date.now()}-${Math.random().toString(36).slice(2)}`;\n")).toEqual(['insecure-random:info']);
    expect(await rnd('const cacheToken = Math.random().toString(36);\n')).toEqual(['insecure-random:info']);
    expect(await rnd('const resetToken = Math.random().toString(36).slice(2);\n')).toEqual(['insecure-random:warning']);
    expect(await rnd('const sessionToken = Math.random().toString(36).slice(2);\n', 'server/login.ts')).toEqual(['insecure-random:warning']);
    expect(await rnd('import requests\nimport random\nrandom_token = tokenify(int(random.random() * 1e16))\n', 'scraper/dwr.py')).toEqual(['py-insecure-random:info']);
    expect(await rnd('import random\nfrom flask import Flask\napi_key = "k" + str(random.randint(1, 10**9))\n', 'app.py')).toEqual(['py-insecure-random:warning']);
  });

  const fstr = (src: string) => scanRules({ 'agent/db.py': src }, ['py-sql-fstring']);
  it('py-sql-fstring: identifiers taken from literal mappings are not reported; interpolated values are', async () => {
    expect(await fstr("TABLES = {'a': 'table_a', 'b': 'table_b'}\nCOLUMN_MAPS = {'table_a': {'x': 'col_x'}}\n\ndef ins(kind, row):\n    table = TABLES[kind]\n    col_map = COLUMN_MAPS.get(table, {})\n    mapped = {}\n    for k, v in row.items():\n        c = col_map.get(k)\n        mapped[c] = v\n    cols = list(mapped.keys())\n    sql = f\"INSERT INTO {table} ({', '.join(cols)}) VALUES (1)\"\n    conn.execute(sql)\n")).toEqual([]);
    expect(await fstr("def ins(table, row):\n    cols = list(row.keys())\n    sql = f\"INSERT INTO {table} ({', '.join(cols)}) VALUES (1)\"\n    conn.execute(sql)\n")).toEqual(['py-sql-fstring:warning']);
    expect(await fstr("def get(uid):\n    return conn.execute(f\"SELECT * FROM users WHERE id = {uid}\")\n")).toEqual(['py-sql-fstring:critical']);
    expect(await fstr("TABLE_MAP = {'x': 'tx'}\n\nclass A:\n    async def run(self, kind):\n        table = TABLE_MAP.get(kind)\n        await self.ins(table, {})\n\n    async def ins(self, table, row):\n        sql = f\"DELETE FROM {table} WHERE 1=1\"\n        await conn.execute(sql)\n")).toEqual([]);
    expect(await fstr("class A:\n    async def run(self, request):\n        await self.ins(request.args['t'], {})\n\n    async def ins(self, table, row):\n        sql = f\"DELETE FROM {table} WHERE 1=1\"\n        await conn.execute(sql)\n")).toEqual(['py-sql-fstring:warning']);
    expect(await fstr("for table in ('a', 'b'):\n    conn.execute(f\"DELETE FROM {table} WHERE 1=1\")\n")).toEqual([]);
  });
});

describe('w1c item 6: leftovers', () => {
  const xss = (src: string, file = 'components/Post.tsx') => scanRules({ [file]: src }, ['xss-sink']);
  it('multi-line DOMPurify.sanitize is not critical; raw request data is', async () => {
    expect(
      await xss(`export function P({ html }: { html: string }) {\n  return (\n    <div\n      dangerouslySetInnerHTML={{\n        __html: DOMPurify.sanitize(\n          html,\n        ),\n      }}\n    />\n  );\n}\n`),
    ).not.toContain('xss-sink:critical');
    expect(await xss('export function P({ q }) { return <div dangerouslySetInnerHTML={{ __html: window.location.search }} />; }')).toEqual(['xss-sink:critical']);
  });
  it('shadcn chart style from constants is not critical', async () => {
    const src = `const THEMES = { light: '', dark: '.dark' } as const;\nexport function ChartStyle({ id, config }: { id: string; config: Record<string, { color?: string }> }) {\n  return (\n    <style\n      dangerouslySetInnerHTML={{\n        __html: Object.entries(THEMES)\n          .map(([theme, prefix]) => \`\${prefix} [data-chart=\${id}] { --color: \${config.x?.color}; }\`)\n          .join('\\n'),\n      }}\n    />\n  );\n}\n`;
    expect(await xss(src, 'components/ui/chart.tsx')).not.toContain('xss-sink:critical');
  });

  const sec = (src: string, file = 'src/auth.ts') => scanRules({ [file]: src }, ['possible-hardcoded-secret', 'hardcoded-secret']);
  it('header-name constants, URL access_token parsing and CI throwaway DB URLs are not secrets', async () => {
    expect(await sec('export const SECRET_HEADER = "X-Webhook-Token";\n')).toEqual([]);
    expect(await sec('const m = hash.match(/access_token=([^&]+)/);\nconst token = new URLSearchParams(hash).get("access_token");\n')).toEqual([]);
    expect(await sec('services:\n  postgres:\n    image: postgres:16\n    env:\n      POSTGRES_PASSWORD: postgres\nenv:\n  DATABASE_URL: postgres://postgres:postgres@localhost:5432/test\n', '.github/workflows/ci.yml')).toEqual([]);
  });
});
