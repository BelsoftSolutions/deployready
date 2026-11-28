import { scanFiles, byRule } from './w2-helpers';

describe('w2: text in strings / JSX is not code', () => {
  it('rls-disabled: JSX prose is not flagged, SQL passed to a DB call still is', async () => {
    const f = await scanFiles({
      'app/docs/page.tsx': 'export default () => (<p>Never run DISABLE ROW LEVEL SECURITY on a table.</p>);\n',
      'lib/migrate.js': 'await db.query("ALTER TABLE t DISABLE ROW LEVEL SECURITY");\n',
    });
    const hits = byRule(f, 'rls-disabled').map((x) => x.file);
    expect(hits).toEqual(['lib/migrate.js']);
  });

  it('sql-injection: a doc template with only escaped ${} is not flagged', async () => {
    const src = [
      'export const post = `',
      'Never write:',
      '  db.query(\\`SELECT * FROM users WHERE id = \\${id}\\`)',
      '`;',
      '',
    ].join('\n');
    const f = await scanFiles({ 'lib/blog.ts': src });
    expect(byRule(f, 'sql-injection')).toHaveLength(0);
  });

  it('sql-injection: a real interpolation and a real concatenation are still flagged', async () => {
    const f = await scanFiles({
      'a.js': 'db.query(`SELECT * FROM users WHERE id = ${req.params.id}`);\n',
      'b.js': 'db.query("SELECT * FROM users WHERE id = " + req.params.id);\n',
    });
    expect(byRule(f, 'sql-injection').map((x) => x.file).sort()).toEqual(['a.js', 'b.js']);
  });

  it('sql-injection: a literal-only concatenation or a JSX sample is not flagged', async () => {
    const f = await scanFiles({
      'a.js': 'const q = "SELECT * FROM users WHERE id = " + "5";\n',
      'b.tsx': 'export const X = () => <pre>{"SELECT * FROM users WHERE id = ${id}"}</pre>;\n',
      'c.tsx': 'export const Y = () => <code>SELECT * FROM users WHERE id = ${id}</code>;\n',
    });
    expect(byRule(f, 'sql-injection')).toHaveLength(0);
  });

  it('sql-injection: Python and PHP files are unchanged', async () => {
    const f = await scanFiles({ 'a.py': 'q = f"SELECT * FROM users WHERE id = {uid}"\ncur.execute(q)\n' });
    expect(byRule(f, 'sql-injection').length + byRule(f, 'py-sql-fstring').length).toBeGreaterThan(0);
  });

  it('supabase-service-role: prose is skipped; identifiers and env var names are kept', async () => {
    const f = await scanFiles({
      'app/page.tsx': 'export default () => <p>Never expose the service_role key in the browser.</p>;\n',
      'lib/a.ts': 'const msg = "Use the service_role key only on the server";\n',
      'lib/b.ts': 'const c = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);\n',
      'lib/c.ts': 'const k = process.env["SUPABASE_SERVICE_ROLE_KEY"];\n',
      'lib/d.ts': "const role = 'service_role';\n",
      'lib/e.ts': 'const serviceRoleKey = service_role;\n',
    });
    expect(byRule(f, 'supabase-service-role').map((x) => x.file).sort()).toEqual(['lib/b.ts', 'lib/c.ts', 'lib/d.ts', 'lib/e.ts']);
  });

  it('jwt-hardcoded-secret: an embedded sample in a template literal is skipped, real code is flagged', async () => {
    const f = await scanFiles({
      'lib/blog.ts': 'export const p = `\nExample:\n  jwt.sign(payload, "supersecret123");\n`;\n',
      'lib/auth.ts': 'const t = jwt.sign(payload, "supersecret123");\n',
    });
    expect(byRule(f, 'jwt-hardcoded-secret').map((x) => x.file)).toEqual(['lib/auth.ts']);
  });

  it('possible-hardcoded-secret inside a >=3 line template literal is demoted to info', async () => {
    const f = await scanFiles({
      'lib/blog.ts': 'export const p = `\nExample .env:\n  const password = "hunter2hunter2";\nend\n`;\n',
      'lib/real.ts': 'const password = "hunter2hunter2";\n',
    });
    const embedded = byRule(f, 'possible-hardcoded-secret').find((x) => x.file === 'lib/blog.ts');
    const real = byRule(f, 'possible-hardcoded-secret').find((x) => x.file === 'lib/real.ts');
    expect(embedded?.severity).toBe('info');
    expect(embedded?.description).toContain('inside an embedded text/code sample');
    expect(real?.severity).toBe('warning');
  });

  it('other rules still fire in code and ignore the same text in a string', async () => {
    const f = await scanFiles({
      'a.js': 'const s = "use eval(x) never";\n',
      'b.js': 'res.setHeader("Access-Control-Allow-Origin", "*");\nconst u = "http://api.example.com/v1";\n',
    });
    expect(byRule(f, 'eval-usage')).toHaveLength(0);
    expect(byRule(f, 'cors-wildcard')).toHaveLength(1);
    expect(byRule(f, 'insecure-http-url')).toHaveLength(1);
  });
});
