import { scanFiles, byRule } from './w2-helpers';

const sev = (f: Awaited<ReturnType<typeof scanFiles>>, rule: string): string[] => byRule(f, rule).map((x) => x.severity);
const awsKey = 'AKIA' + 'Q7RT4VK9MZX2LPW8';

describe('w1o: hardcoded-secret context', () => {
  it('fixtures in test files are info', async () => {
    const f = await scanFiles({ 'tests/conn.test.ts': "vi.stubEnv('DATABASE_URL', 'postgres://svc:" + 'x9Kq2LmZ7vRt4' + "@db.internal.example:5432/app');\n" });
    expect(sev(f, 'hardcoded-secret')).not.toContain('critical');
  });
  it('a live-shaped key in a test file is a warning (never critical in test code)', async () => {
    const f = await scanFiles({ 'tests/aws.test.ts': `const k = "${awsKey}";\n` });
    expect(sev(f, 'hardcoded-secret')).toContain('warning');
    expect(sev(f, 'hardcoded-secret')).not.toContain('critical');
  });
  it('a live-shaped key in app code stays critical', async () => {
    const f = await scanFiles({ 'src/aws.ts': `const k = "${awsKey}";\n` });
    expect(sev(f, 'hardcoded-secret')).toContain('critical');
  });
  it('Azurite emulator account in compose is info', async () => {
    const f = await scanFiles({ 'docker/docker-compose.yml': 'services:\n  app:\n    environment:\n      CONN: "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=' + 'Eby8vdM02xNOcqFlqUwJ' + 'Pxx7yZq9LmK4tRvB2nWs6HjD8aFcE3gYu1oXiPzQ+kA5bVh/NdT0sCwLrMe9J7yG==;BlobEndpoint=http://azurite:10000/devstoreaccount1;"\n' });
    expect(sev(f, 'hardcoded-secret')).not.toContain('critical');
  });
  it('Firebase google-services.json client key is info', async () => {
    const f = await scanFiles({ 'app/google-services.json': '{"client":[{"api_key":[{"current_key":"AIza' + 'SyD3kQ8mZ4vRt7LpW2nB6cF9hJ1xYe5uTqA' + '"}]}]}\n' });
    expect(sev(f, 'hardcoded-secret')).not.toContain('critical');
  });
  it('MinIO example credentials in a compose file are info', async () => {
    const f = await scanFiles({ 'docker-compose.yml': 'services:\n  minio:\n    image: minio/minio\n    environment:\n      - MINIO_ROOT_USER=AKIAIOSFODNN7EXAMPLE\n      - MINIO_ROOT_PASSWORD=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY\n' });
    expect(sev(f, 'hardcoded-secret')).not.toContain('critical');
  });
  it('a private-key header with an ellipsis in a docstring is info', async () => {
    const f = await scanFiles({ 'conf.py': 'EXAMPLE = {"responder_key": "-----BEGIN PRIVATE KEY-----\\n..."}\n' });
    expect(sev(f, 'hardcoded-secret')).not.toContain('critical');
  });
  it('Flask SECRET_KEY in a tests.py module is info, in app code critical', async () => {
    const t = await scanFiles({ 'apps/tests.py': 'settings.SECRET_KEY = "a-long-random-value-0123456789abcdef"\n' });
    expect(sev(t, 'flask-hardcoded-secret-key')).not.toContain('critical');
    const a = await scanFiles({ 'app.py': 'app.secret_key = "a-long-random-value-0123456789abcdef"\n' });
    expect(sev(a, 'flask-hardcoded-secret-key')).toContain('critical');
  });
});

describe('w1o: security definer locked to the server', () => {
  const sql = (extra: string) => ({ 'supabase/migrations/001.sql': `create table public.user_roles (user_id uuid, role text, email text);\nalter table public.user_roles enable row level security;\nCREATE FUNCTION public.upsert_it(_user_id uuid, _email text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$ BEGIN UPDATE public.user_roles SET email = _email WHERE user_id = _user_id; END; $$;\n${extra}\n` });
  it('revoked from public and authenticated is not critical', async () => {
    const f = await scanFiles(sql('REVOKE ALL ON FUNCTION public.upsert_it(uuid, text) FROM PUBLIC;\nREVOKE ALL ON FUNCTION public.upsert_it(uuid, text) FROM authenticated;\nGRANT EXECUTE ON FUNCTION public.upsert_it(uuid, text) TO service_role;'));
    expect(sev(f, 'security-definer-rls-bypass')).not.toContain('critical');
  });
  it('still critical when callable by authenticated with a caller-supplied user id', async () => {
    const f = await scanFiles(sql(''));
    expect(sev(f, 'security-definer-rls-bypass')).toContain('critical');
  });
});

describe('w1o: single false-positive classes', () => {
  it('db.exec of a constant DROP TABLE is not command injection', async () => {
    const f = await scanFiles({ 'src/cache.ts': "const RESULTS_TABLE = 'results';\nexport function reset(db: any) {\n  db.exec(`DROP TABLE ${RESULTS_TABLE}`);\n}\n" });
    expect(sev(f, 'command-injection')).toEqual([]);
  });
  it('a shell command built from a server env var is not flagged', async () => {
    const f = await scanFiles({ 'server/index.js': "const { execSync } = require('child_process');\nconst geminiPath = process.env.GEMINI_PATH || 'gemini';\nexecSync(`which ${geminiPath}`);\n" });
    expect(sev(f, 'command-injection')).not.toContain('critical');
  });
  it('still critical: shell command with a request value', async () => {
    const f = await scanFiles({ 'server/index.js': "const { execSync } = require('child_process');\napp.post('/co', (req, res) => {\n  execSync(`git checkout ${req.body.branch}`);\n});\n" });
    expect(sev(f, 'command-injection')).toContain('critical');
  });
  it('still critical: shell command with a function parameter', async () => {
    const f = await scanFiles({ 'server/git.js': "const { execSync } = require('child_process');\nfunction co(branch) {\n  execSync(`git checkout ${branch}`);\n}\n" });
    expect(sev(f, 'command-injection')).toContain('critical');
  });
  it('f-string passed to sqlglot.parse_one is not SQL injection', async () => {
    const f = await scanFiles({ 'sl/graph.py': 'import sqlglot\n\ndef cols(on_clause, dialect):\n    quoted = quote_reserved_identifiers(on_clause, dialect)\n    tree = sqlglot.parse_one(\n        f"SELECT 1 FROM _a JOIN _b ON {quoted}", read=dialect\n    )\n    return tree\n' });
    expect(sev(f, 'py-sql-fstring')).toEqual([]);
  });
  it('still critical: f-string with a request value in cursor.execute', async () => {
    const f = await scanFiles({ 'app.py': 'from flask import request\n\ndef q(cur):\n    name = request.args.get("n")\n    cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'")\n' });
    expect(sev(f, 'py-sql-fstring')).toContain('critical');
  });
  it('path guarded by canAccessFile is not path traversal; unguarded is', async () => {
    const guarded = "import fs from 'fs';\nexport async function GET(req: any) {\n  const filePath = req.nextUrl.searchParams.get('filePath');\n  if (!(await canAccessFile(user.id, filePath))) return new Response('no', { status: 404 });\n  return new Response(fs.readFileSync(filePath));\n}\n";
    const open = "import fs from 'fs';\nexport async function GET(req: any) {\n  const filePath = req.nextUrl.searchParams.get('filePath');\n  return new Response(fs.readFileSync(filePath));\n}\n";
    expect(sev(await scanFiles({ 'app/api/img/route.ts': guarded }), 'path-traversal')).toEqual([]);
    expect(sev(await scanFiles({ 'app/api/img/route.ts': open }), 'path-traversal')).toContain('critical');
  });
});
