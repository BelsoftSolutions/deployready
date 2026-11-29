import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

// Real-app benchmark (0.7.1): an app kept its SQL in supabase/migrations but talked to Neon through its own API, so
// 85 "table without RLS" criticals were not reachable by anyone. With a Supabase client they stay critical.
const SQL = 'create table public.orders (id uuid primary key, user_id uuid not null, email text, total int);\n' +
  'create table public.users (id uuid primary key, email text, password_hash text);\nalter table public.users enable row level security;\n';

async function rlsSeverities(pkg: Record<string, string>): Promise<string[]> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-rlsx-'));
  fs.mkdirSync(path.join(dir, 'supabase', 'migrations'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'supabase', 'migrations', '001_init.sql'), SQL);
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'x', dependencies: pkg }));
  const f = await VulnerabilityDetector.scan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  return f.filter((x) => x.rule === 'rls-not-enabled').map((x) => x.severity);
}

describe('RLS findings follow API exposure', () => {
  it('a supabase/ folder next to Neon and no Supabase client: info', async () => {
    expect(await rlsSeverities({ '@neondatabase/serverless': '^1.0.0' })).toEqual(['info']);
  });
  it('a Supabase client: still critical', async () => {
    expect(await rlsSeverities({ '@supabase/supabase-js': '^2.0.0', pg: '^8.0.0' })).toEqual(['critical']);
  });
  it('a supabase/ folder and no other driver: still reported as before', async () => {
    expect(await rlsSeverities({})).toEqual(['critical']);
  });
});
