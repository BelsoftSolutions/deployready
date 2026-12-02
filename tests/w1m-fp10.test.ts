import { scanFiles, scanTrackedFiles, byRule } from './w2-helpers';

const sev = async (files: Record<string, string>, rule: string): Promise<string[]> =>
  byRule(await scanFiles(files), rule).map((f) => `${f.severity}:${f.file}`);

describe('w1m rls-disabled in scripts that re-enable', () => {
  const script = (tail: string): string =>
    "import postgres from 'postgres'\nconst sql = postgres(process.env.DATABASE_URL!)\n" +
    'async function main() {\n' +
    '  await sql`ALTER TABLE sessions DISABLE ROW LEVEL SECURITY`\n' +
    '  await sql`ALTER TABLE messages DISABLE ROW LEVEL SECURITY`\n' +
    '  await sql`TRUNCATE sessions`\n' +
    tail +
    '}\nmain()\n';
  const reenable =
    '  await sql`ALTER TABLE sessions ENABLE ROW LEVEL SECURITY`\n  await sql`ALTER TABLE messages ENABLE ROW LEVEL SECURITY`\n';

  it('a cleanup script that re-enables RLS is not critical', async () => {
    const r = await sev({ 'scripts/cleanup.ts': script(reenable) }, 'rls-disabled');
    expect(r.filter((x) => x.startsWith('critical') || x.startsWith('warning'))).toEqual([]);
  });
  it('a script that never re-enables stays critical', async () => {
    const r = await sev({ 'scripts/cleanup.ts': script('') }, 'rls-disabled');
    expect(r.some((x) => x.startsWith('critical'))).toBe(true);
  });
  it('re-enabling only another table does not excuse the disabled one', async () => {
    const r = await sev({ 'scripts/cleanup.ts': script('  await sql`ALTER TABLE messages ENABLE ROW LEVEL SECURITY`\n') }, 'rls-disabled');
    expect(r.filter((x) => x.startsWith('critical')).length).toBe(1);
  });
  it('a plain SQL migration that disables RLS and leaves it off stays flagged', async () => {
    const r = await sev({ 'supabase/migrations/001.sql': 'create table t(id int);\nalter table t disable row level security;\n' }, 'rls-disabled');
    expect(r.length).toBeGreaterThan(0);
  });
});

describe('w1m sql-injection with code-constant identifiers', () => {
  const repo = (body: string): string =>
    'export class Repo {\n  constructor(private db: any, protected readonly tableName: string) {}\n' +
    '  getTable() { return this.tableName }\n  getPrimaryKey() { return "id" }\n' +
    body +
    '}\n';
  it('table/column names from this.* with $n params are not injection', async () => {
    const src = repo(
      '  async drop(id: string) {\n    const sql = `DELETE FROM ${this.getTable()} WHERE ${this.getPrimaryKey()} = $1`\n    return this.db.query(sql, [id])\n  }\n' +
        '  async insert(data: Record<string, unknown>) {\n    const keys = Object.keys(data)\n    const placeholders = keys.map((_, i) => `$${i + 1}`).join(", ")\n    const sql = `\n      INSERT INTO ${this.getTable()} (${keys.join(", ")})\n      VALUES (${placeholders})\n    `\n    return this.db.query(sql, Object.values(data))\n  }\n',
    );
    expect(await sev({ 'src/repo.ts': src }, 'sql-injection')).toEqual([]);
  });
  it('a request value interpolated next to the table still fires', async () => {
    const src =
      "import express from 'express'\nconst app = express()\n" +
      'app.get("/u", async (req, res) => {\n  const r = await db.query(`SELECT * FROM users WHERE name = \'${req.query.name}\'`)\n  res.json(r)\n})\n';
    expect((await sev({ 'src/app.ts': src }, 'sql-injection')).some((x) => x.startsWith('critical'))).toBe(true);
  });
  it('a function parameter interpolated into the value still fires', async () => {
    const src = "export async function find(db: any, name: string) {\n  return db.query(`SELECT * FROM users WHERE name = '${name}'`)\n}\n";
    expect((await sev({ 'src/q.ts': src }, 'sql-injection')).length).toBeGreaterThan(0);
  });
  it('a table taken from a parameter still fires even with this.* ids', async () => {
    const src = repo('  async one(table: string, id: string) {\n    return this.db.query(`SELECT * FROM ${table} WHERE id = $1`, [id])\n  }\n');
    expect((await sev({ 'src/repo.ts': src }, 'sql-injection')).length).toBeGreaterThan(0);
  });
});

describe('w1m env templates', () => {
  it.each(['.env.template', '.env.template.production', '.env.example', '.env.sample', '.env.dist', '.env.staging.template'])(
    '%s is not a committed secrets file',
    async (name) => {
      const f = await scanTrackedFiles({ [name]: 'DATABASE_URL=postgres://u:p@db.internal/app\nJWT_SECRET=GENERATE_ULTRA_SECURE_RANDOM_VALUE_HERE_64\n' });
      expect(byRule(f, 'env-not-ignored')).toEqual([]);
    },
  );
  it('a real committed .env is still critical', async () => {
    const f = await scanTrackedFiles({ '.env': 'JWT_SECRET=k9Xq2LmPv8Zt4Rw7Bn3Yc6Hd1Js5Fg0A\n' });
    expect(byRule(f, 'env-not-ignored').some((x) => x.severity === 'critical')).toBe(true);
  });
});

describe('w1m test fixtures and scanner configs', () => {
  const bearer = (n: string): string => `const h = { Authorization: 'Bearer ${n}' }\n`;
  it.each([
    ['test-auth.js', bearer('invalid.token.here')],
    ['test-auth.js', "const h = {\n  'Authorization': 'Bearer invalid.token.here'\n}\n"],
    ['src/auth.ts', bearer('invalid.token.here')],
    ['api-tests.json', '{"value": "Bearer invalid.token.here"}\n'],
    ['tests/api.json', '{"value": "Bearer abc.def.ghi"}\n'],
  ])('fake bearer in %s does not fire above info', async (file, src) => {
    expect((await sev({ [file]: src }, 'hardcoded-secret')).filter((x) => !x.startsWith('info'))).toEqual([]);
  });
  it('a secret-scanner config file does not fire', async () => {
    const toml = "[[rules]]\nid = \"pem\"\nregex = '''-----BEGIN (?:RSA )?PRIVATE KEY-----'''\ntoken = \"Bearer invalid.token.here\"\n";
    expect(await sev({ '.gitleaks.toml': toml }, 'hardcoded-secret')).toEqual([]);
  });
  it('a real-looking bearer token in app code still fires', async () => {
    const tok = 'k9Xq2LmPv8Zt4Rw7' + 'Bn3Yc6Hd1Js5Fg0A' + 'Qw3Er5Ty7Ui9Op1As';
    expect((await sev({ 'src/api.ts': bearer(tok) }, 'hardcoded-secret')).length).toBeGreaterThan(0);
  });
});

describe('w1m tls-verification-disabled in generated code', () => {
  it('inside a template that generates another project is info', async () => {
    const src =
      'export function gen(hasDb: boolean) {\n  return `\nconst express = require("express");\n${hasDb ? `const pool = new Pool({\n  ssl: { rejectUnauthorized: false }\n});` : ""}\napp.listen(3000);\n`\n}\n';
    const r = await sev({ 'src/gen.ts': src }, 'tls-verification-disabled');
    expect(r.filter((x) => !x.startsWith('info'))).toEqual([]);
  });
  it('real code still fires', async () => {
    const src = "import https from 'https'\nexport const agent = new https.Agent({ rejectUnauthorized: false })\n";
    expect((await sev({ 'src/client.ts': src }, 'tls-verification-disabled')).some((x) => x.startsWith('critical'))).toBe(true);
  });
});

describe('w1m missing-auth-route', () => {
  const base =
    "import express from 'express'\nimport { requireAuth } from './auth'\nconst router = express.Router()\nrouter.get('/me', requireAuth, (req, res) => res.json({}))\n";
  it('a spread guard array counts as guarded', async () => {
    const src =
      base +
      "const storeAdminGuard = requireStoreAdmin.map((m) => m)\nrouter.post('/orders', ...storeAdminGuard, ctrl.create)\nrouter.delete('/orders/:id', ...adminGuards, ctrl.drop)\nexport default router\n";
    expect(await sev({ 'src/routes/a.ts': src }, 'missing-auth-route')).toEqual([]);
  });
  it('an unguarded route next to them still fires', async () => {
    const src = base + "router.post('/orders', ctrl.create)\nrouter.delete('/orders/:id', ...cors, ctrl.drop)\nexport default router\n";
    expect((await sev({ 'src/routes/a.ts': src }, 'missing-auth-route')).length).toBeGreaterThan(0);
  });
  it('an http client call in a service is not a route', async () => {
    const src = base + "export async function push(shopifyClient: any, payload: any) {\n  return shopifyClient.post('/draft_orders.json', payload)\n}\n";
    expect(await sev({ 'src/svc.ts': src }, 'missing-auth-route')).toEqual([]);
  });
});

describe('w1m hardcoded smtp app password', () => {
  const pw = 'abcd' + 'efgh' + 'ijkl' + 'mnop';
  it('a literal 16-char app password in nodemailer auth is flagged', async () => {
    const src = `import nodemailer from 'nodemailer'\nexport const t = nodemailer.createTransport({ service: 'gmail', auth: { user: 'bot@example.com', pass: '${pw}' } })\n`;
    const r = await scanFiles({ 'src/mail.ts': src });
    expect(r.filter((f) => /hardcoded-secret/.test(f.rule) && f.severity !== 'info').length).toBeGreaterThan(0);
    expect(JSON.stringify(r)).not.toContain(pw);
  });
  it('env-driven password is not flagged', async () => {
    const src = "import nodemailer from 'nodemailer'\nexport const t = nodemailer.createTransport({ service: 'gmail', auth: { user: process.env.MAIL_USER, pass: process.env.MAIL_PASS } })\n";
    expect((await scanFiles({ 'src/mail.ts': src })).filter((f) => /hardcoded-secret/.test(f.rule))).toEqual([]);
  });
  it('a placeholder password is not flagged', async () => {
    const src = "import nodemailer from 'nodemailer'\nexport const t = nodemailer.createTransport({ auth: { user: 'a@b.co', pass: 'your-app-password' } })\n";
    expect((await scanFiles({ 'src/mail.ts': src })).filter((f) => /hardcoded-secret/.test(f.rule))).toEqual([]);
  });
});
