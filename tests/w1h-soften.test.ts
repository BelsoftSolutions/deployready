import { scanFiles, byRule } from './w2-helpers';
import { allJwtsExpired } from '../src/analysis/softenFindings';

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (payload: object) => `eyJ${b64({ alg: 'HS256' }).slice(3)}.${b64(payload)}.${'s'.repeat(43)}`.replace(/^eyJ/, 'eyJ');
const HDR = b64({ alg: 'HS256', typ: 'JWT' });
const token = (p: object) => `${HDR}.${b64(p)}.${'Q'.repeat(43)}`;
void jwt;

describe('w1h: expired tokens and local-dev credentials', () => {
  it('allJwtsExpired reads exp without printing the payload', () => {
    expect(allJwtsExpired(`x '${token({ sub: 'u', exp: 1500000000 })}'`)).toBe(true);
    expect(allJwtsExpired(`x '${token({ sub: 'u', exp: 4102444800 })}'`)).toBe(false);
    expect(allJwtsExpired(`x '${token({ sub: 'u' })}'`)).toBe(false);
  });
  it('an expired JWT in a committed database backup is info', async () => {
    const f = await scanFiles({
      'db/app_backup.sql': `INSERT INTO auth_tokens VALUES (1, '${token({ sub: 'u1', exp: 1500000000 })}');\n`,
      'db/other_backup.sql': `INSERT INTO auth_tokens VALUES (1, '${token({ sub: 'u1', exp: 4102444800 })}');\n`,
    });
    const hs = byRule(f, 'hardcoded-secret');
    const sev = (file: string) => hs.filter((x) => x.file === file).map((x) => x.severity);
    expect(sev('db/app_backup.sql').every((s) => s === 'info')).toBe(true);
  });
  it('postgres:postgres@localhost in a Dockerfile / compose file is info; a real password stays critical', async () => {
    const f = await scanFiles({
      Dockerfile: 'FROM node:20\nENV DATABASE_URL=postgresql://postgres:postgres@localhost:5432/app\n',
      'docker-compose.yml': 'services:\n  api:\n    environment:\n      DATABASE_URL: postgresql://app:Zq8vK2mXr9TpLw4Hn7Bc@db.internal.acme-prod.net:5432/app\n',
    });
    const all = f.filter((x) => x.rule === 'hardcoded-secret' || x.rule === 'docker-secret-in-env');
    expect(all.filter((x) => x.file === 'Dockerfile').every((x) => x.severity === 'info')).toBe(true);
    expect(all.filter((x) => x.file === 'docker-compose.yml').some((x) => x.severity === 'critical')).toBe(true);
  });
  it('flask SECRET_KEY set only in a DEBUG branch is a warning; unconditional stays critical', async () => {
    const f = await scanFiles({
      'requirements.txt': 'flask\n',
      'dev_cfg.py': "import os\nif DEBUG:\n    SECRET_KEY = 'dev-only-key-9f2'\nelse:\n    SECRET_KEY = os.environ['SECRET_KEY']\n",
      'prod_cfg.py': "SECRET_KEY = 'a-real-looking-secret-zx81'\n",
    });
    const k = byRule(f, 'flask-hardcoded-secret-key');
    expect(k.find((x) => x.file === 'dev_cfg.py')?.severity).toBe('warning');
    expect(k.find((x) => x.file === 'prod_cfg.py')?.severity).toBe('critical');
  });
});

describe('w1h: internal tool RLS, cleanup definers, read-only search tools', () => {
  const POLICY = 'create table profiles (id uuid primary key, email text, phone text);\ncreate table transactions (id uuid primary key, amount numeric, user_id uuid);\nalter table profiles enable row level security;\nalter table transactions enable row level security;\ncreate policy open_all on profiles for all to authenticated using (true) with check (true);\ncreate policy open_all on transactions for all to authenticated using (true) with check (true);\n';
  it('authenticated-only broad policy in a documented internal app is a warning', async () => {
    const f = await scanFiles({ 'README.md': '# Deals\nAn internal tool for our team. Signups are disabled.\n', 'supabase/migrations/001.sql': POLICY });
    const r = byRule(f, 'rls-permissive-policy');
    expect(r.length).toBeGreaterThan(0);
    expect(r.every((x) => x.severity !== 'critical')).toBe(true);
  });
  it('same policy without the internal signal stays critical', async () => {
    const f = await scanFiles({ 'README.md': '# Deals\nA public marketplace.\n', 'supabase/migrations/001.sql': POLICY });
    expect(byRule(f, 'rls-permissive-policy').some((x) => x.severity === 'critical')).toBe(true);
  });
  it('no-argument expiry function is info', async () => {
    const f = await scanFiles({
      'supabase/migrations/001.sql':
        "create table public.invites (id uuid primary key, expires_at timestamptz);\nalter table public.invites enable row level security;\ncreate or replace function public.expire_invites() returns void language plpgsql security definer set search_path = public as $$\nbegin\n  delete from public.invites where expires_at < now();\nend;\n$$;\n",
    });
    const d = f.filter((x) => /security-definer/.test(x.rule));
    expect(d.every((x) => x.severity === 'info')).toBe(true);
  });
});
