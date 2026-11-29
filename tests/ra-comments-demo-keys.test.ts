import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';
import { scanSupabaseFiles } from '../src/supabase/static';

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (payload: object) => `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(payload)}.${'s'.repeat(43)}`;

async function rules(files: Record<string, string>): Promise<string[]> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-cmt-'));
  for (const [rel, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), body);
  }
  const out = (await VulnerabilityDetector.scan(root)).map((f) => `${f.rule}@${f.file}`);
  fs.rmSync(root, { recursive: true, force: true });
  return out;
}

describe('real-app benchmark 0.7.1: commented-out code, demo keys, public widget tokens, Bolt discarded migrations', () => {
  it('line rules ignore matches inside JS comments', async () => {
    const r = await rules({
      'src/lib/gh.js': "export const h = {\n  Accept: 'application/json',\n  // 'Authorization': `token ${process.env.NEXT_PUBLIC_GITHUB_TOKEN}`\n};\n/* eval(userInput) */\n",
      'src/lib/live.js': 'export const t = process.env.NEXT_PUBLIC_GITHUB_TOKEN;\n',
    });
    expect(r.filter((x) => /next-public-secret|eval-usage/.test(x))).toEqual(['next-public-secret@src/lib/live.js']);
  });

  it('a NEXT_PUBLIC_USERBACK_ACCESS_TOKEN is a public widget token', async () => {
    expect((await rules({ 'src/app/p.tsx': "'use client';\nexport const t = process.env.NEXT_PUBLIC_USERBACK_ACCESS_TOKEN;\n" })).filter((x) => x.startsWith('next-public-secret'))).toEqual([]);
  });

  it('the local supabase-demo service key in client-side test utils is not a leaked service key; a real one is', () => {
    const demo = jwt({ iss: 'supabase-demo', role: 'service_role', exp: 1983812996 });
    const real = jwt({ iss: 'supabase', ref: 'abcdefghijklmnopqrst', role: 'service_role', iat: 1700000000, exp: 2000000000 });
    const vite = { relPath: 'vite.config.ts', source: 'export default {}' };
    const run = (k: string) => scanSupabaseFiles([vite, { relPath: 'src/test-utils/client.ts', source: `const KEY = '${k}';\n` }]).findings.map((f) => f.rule);
    expect(run(demo)).not.toContain('supabase-service-jwt-client');
    expect(run(real)).toContain('supabase-service-jwt-client');
  });

  it('skips Bolt discarded migrations', async () => {
    const sql = 'create table public.notes (id int, user_id uuid, body text);\n';
    const r = await rules({ '.bolt/supabase_discarded_migrations/001.sql': sql, 'supabase/migrations/001.sql': 'create table public.x (id int); alter table public.x enable row level security;\n', 'src/main.tsx': "import { createClient } from '@supabase/supabase-js';\n" });
    expect(r.filter((x) => x.includes('.bolt'))).toEqual([]);
    expect(r.length).toBeGreaterThan(0);
  });
});
