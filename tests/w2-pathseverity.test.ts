import { scanFiles, scanTrackedFiles, byRule } from './w2-helpers';

const SECRET = 'sk_' + 'live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2';

describe('w2: tests and examples are not shipped', () => {
  it('findings in test paths drop to info with a note', async () => {
    const f = await scanFiles({
      'backend/tests/test_a.py': 'exec(code)\n',
      'src/app.py': 'exec(code)\n',
    });
    const hits = byRule(f, 'py-eval-exec');
    const t = hits.find((x) => x.file === 'backend/tests/test_a.py')!;
    const a = hits.find((x) => x.file === 'src/app.py')!;
    expect(t.severity).toBe('info');
    expect(t.description).toContain('in test code (not deployed)');
    expect(a.severity).toBe('critical');
  });

  it('example/docs paths are capped at warning', async () => {
    const f = await scanFiles({ 'examples/demo/app.js': 'eval(x);\n' });
    expect(byRule(f, 'eval-usage')[0]!.severity).toBe('warning');
  });

  it('a high-confidence provider key in tests is a warning, never critical', async () => {
    const f = await scanFiles({ 'tests/fixtures/k.js': `const k = "${SECRET}";\n` });
    const s = byRule(f, 'hardcoded-secret')[0];
    expect(s?.severity).toBe('warning');
  });
});

describe('w2: .env handling', () => {
  it('a .env.local.example template is never reported', async () => {
    const f = await scanTrackedFiles({ '.env.local.example': 'API_KEY=changeme\n', 'index.js': 'x\n' });
    expect(byRule(f, 'env-not-ignored')).toHaveLength(0);
  });

  it('a tracked .env with only placeholders is a warning', async () => {
    const f = await scanTrackedFiles({
      '.env': 'SECRET_KEY=changethis\nPOSTGRES_PASSWORD=changethis\nFIRST_SUPERUSER=admin@example.com\nDATABASE_URL=postgresql://postgres:${POSTGRES_PASSWORD}@localhost:5432/app\nSMTP_HOST=localhost\nTOKEN=\nAPI_KEY=your-api-key\nX=<fill-me>\n',
    });
    const x = byRule(f, 'env-not-ignored')[0]!;
    expect(x.severity).toBe('warning');
    expect(x.title).toBe('Committed .env holds no private secrets (placeholders or public values)');
  });

  it('a tracked .env with only localhost URLs is a warning', async () => {
    const f = await scanTrackedFiles({ '.env': 'VITE_API_URL=http://localhost:8000\n' });
    expect(byRule(f, 'env-not-ignored')[0]!.severity).toBe('warning');
  });

  it('a tracked .env with a real-looking value stays critical', async () => {
    const f = await scanTrackedFiles({ '.env': 'SECRET_KEY=changethis\nSESSION_SECRET=9fA3kLz81QmXv02bTyR7uWc4\n' });
    expect(byRule(f, 'env-not-ignored')[0]!.severity).toBe('critical');
    const g = await scanTrackedFiles({ '.env': 'STRIPE_KEY=' + SECRET + '\n' });
    expect(byRule(g, 'env-not-ignored')[0]!.severity).toBe('critical');
    const h = await scanTrackedFiles({ '.env': 'DATABASE_URL=postgres://admin:Zx81kqPlm2@db.internal:5432/app\n' });
    expect(byRule(h, 'env-not-ignored')[0]!.severity).toBe('critical');
  });
});
