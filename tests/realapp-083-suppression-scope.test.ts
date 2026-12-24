import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { isRequestHandler, isStandaloneScript } from '../src/analysis/entryPoint';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';
import { HistoryParser } from '../src/secrets/history';
import type { Finding } from '../src/types';

/** A name or a path alone must not decide that something is safe: each narrowed rule, with the case it must still report. */
async function scan(files: Record<string, string>) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-scope-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
      fs.writeFileSync(path.join(root, rel), content);
    }
    return await VulnerabilityDetector.scan(root);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

const INIT =
  'create table public.notes (id uuid primary key, owner uuid);\nalter table public.notes enable row level security;\ncreate policy own on public.notes for select to authenticated using (auth.uid() = owner);\n';
const OFF = 'alter table public.notes disable row level security;\n';
const disabled = async (files: Record<string, string>) => (await scan(files)).some((f: Finding) => f.rule === 'rls-disabled');

describe('rollback scripts', () => {
  it('replays anything applied by place or version number', async () => {
    expect(await disabled({ 'supabase/migrations/20240101_init.sql': INIT, 'supabase/migrations/20240201_notes.down.sql': OFF })).toBe(true);
    expect(await disabled({ 'db/migrations/001_init.sql': INIT, 'db/migrations/002_rollback_notes.sql': OFF })).toBe(true);
  });
  it('skips a real down script', async () => {
    expect(await disabled({ 'migrations/001_init.up.sql': INIT, 'migrations/001_init.down.sql': OFF })).toBe(false);
    expect(await disabled({ 'supabase/migrations/20240101_init.sql': INIT, 'db/rollbacks/notes.sql': OFF })).toBe(false);
  });
});

describe('data scripts named migrate- / backfill-', () => {
  const cli = 'export async function run(db, t) {\n  return db.query(`select * from ${t}`);\n}\nif (require.main === module) run(db, process.argv[2]);\n';
  it('is a script with a command-line entry that only tests import', () => {
    const sources = new Map([
      ['src/db/migrate-x.ts', cli],
      ['test/migrate-x.test.ts', "import { run } from '../src/db/migrate-x';\n"],
    ]);
    expect(isStandaloneScript('src/db/migrate-x.ts', sources)).toBe(true);
  });
  it('is not one when the app imports it', () => {
    const sources = new Map([
      ['src/db/migrate-x.ts', cli],
      ['src/server.ts', "const { run } = require('./db/migrate-x');\n"],
    ]);
    expect(isStandaloneScript('src/db/migrate-x.ts', sources)).toBe(false);
  });
  it.each([
    'pages/api/migrate-users.ts',
    'app/api/backfill-orders/route.ts',
    'server/api/migrate-users.ts',
    'supabase/functions/backfill-orders/index.ts',
    'api/migrate-users.js',
  ])('treats %s as served to the web', (file) => {
    expect(isRequestHandler(file, '')).toBe(true);
  });
  it('treats an Express route file and request input as served to the web', () => {
    expect(isRequestHandler('src/migrate-users.ts', "router.post('/x', h);\n")).toBe(true);
    expect(isRequestHandler('src/migrate-users.ts', 'const id = req.query.id;\n')).toBe(true);
    expect(isRequestHandler('src/migrate-users.ts', cli)).toBe(false);
  });
});

describe('password recovery routes', () => {
  it('still reports a reset on a named account', async () => {
    const found = await scan({
      'package.json': '{"dependencies":{"express":"4"}}',
      'server.js':
        "const express = require('express');\nconst app = express();\napp.post('/login', requireAuth, (req, res) => res.send(1));\napp.get('/me', requireAuth, (req, res) => res.send(1));\napp.post('/users/:id/password-reset', async (req, res) => {\n  await db.query('update users set password = $1 where id = $2', [req.body.password, req.params.id]);\n  res.send(1);\n});\n",
    });
    expect(found.some((f: Finding) => f.rule === 'missing-auth-route')).toBe(true);
  });
});

describe('history: firebaseConfig', () => {
  const KEY = 'AI' + 'za' + 'SyD4kQ9mZ2xP7vL1nB8tR3wY6cF0hJ5gAeU';
  const feed = (lines: string[]) => {
    const p = new HistoryParser();
    for (const l of ['\x01abc1234', '+++ b/src/main.tsx', '@@ -0,0 +1,9 @@', ...lines]) p.feed(l);
    return p.hits;
  };
  it('does not reach past the end of the object', () => {
    expect(feed(['+const firebase = {', '+  authDomain: "demo.firebaseapp.com",', '+};', '+const gemini = {', `+  apiKey: "${KEY}",`, '+};']).length).toBe(1);
    expect(feed(['+const gemini = {', `+  apiKey: "${KEY}",`, '+};', '+const firebase = {', '+  authDomain: "demo.firebaseapp.com",', '+};']).length).toBe(1);
  });
});
