/**
 * 0.8.1: code and SQL injection straight from request input is critical (and blocks READY), and a live Stripe key is still reported
 * when its literal happens to contain a word like "EXAMPLE". Genuine placeholders stay quiet.
 */
import { applyCriticalTier, setCriticalTierEnabled } from '../src/analysis/criticalTier';
import { hasDirectRequestInput } from '../src/analysis/rules';
import { isExampleKeyBody, isLiveKeyDespiteExampleWord } from '../src/secrets/placeholder';
import { shouldFail, summarize } from '../src/core/CiGate';
import { scanFiles } from './w2-helpers';

// Built at run time so the test file itself never holds a key-shaped literal.
const live = (body: string): string => ['sk', 'live', body].join('_');
const LIVE = live('51EXAMPLEaB3dE5gH7jK9mN1pQ3sT5vW7xY');
const tiered = async (files: Record<string, string>) => { const out = await scanFiles(files); applyCriticalTier(out); return out; };

describe('0.8.1 injection from request input is critical', () => {
  beforeAll(() => setCriticalTierEnabled(true));
  afterAll(() => setCriticalTierEnabled(false));

  it('eval(req.query.expr) is a proven critical, not a warning', async () => {
    const out = await tiered({ 'server.js': "const app = require('express')();\napp.get('/calc', (req, res) => {\n  res.send(String(eval(req.query.expr)));\n});\n" });
    const f = out.find((x) => x.rule === 'eval-usage');
    expect(f?.severity).toBe('critical');
    expect(f?.proven).toBe(true);
    expect(shouldFail(summarize(out), 'critical')).toBe(true);
  });

  it('SQL concatenated from req.query is a proven critical', async () => {
    const out = await tiered({ 'server.js': "app.get('/u', async (req, res) => {\n  const rows = await db.query(\"SELECT * FROM users WHERE name = '\" + req.query.name + \"'\");\n  res.json(rows);\n});\n" });
    const f = out.find((x) => x.rule === 'sql-injection');
    expect(f?.severity).toBe('critical');
    expect(f?.proven).toBe(true);
  });

  it('a Python f-string query on request.args is a proven critical', async () => {
    const out = await tiered({ 'app.py': "from flask import request\n@app.route('/u')\ndef u():\n    cur.execute(f\"SELECT * FROM users WHERE name = '{request.args['name']}'\")\n" });
    const f = out.find((x) => x.rule === 'py-sql-fstring');
    expect(f?.severity).toBe('critical');
    expect(f?.proven).toBe(true);
  });

  it('parameterized SQL and eval on a constant stay below critical', async () => {
    const out = await tiered({ 'server.js': "app.get('/u', async (req, res) => {\n  await db.query('SELECT * FROM users WHERE name = $1', [req.query.name]);\n  eval('1 + 1');\n});\n" });
    expect(out.filter((x) => x.severity === 'critical' && (x.rule === 'sql-injection' || x.rule === 'eval-usage'))).toEqual([]);
  });

  it('recognises direct request input across frameworks', () => {
    for (const s of ['req.query.expr', 'request.body.x', 'ctx.params.id', "request.args['q']", 'request.GET.get("q")', 'url.searchParams.get("q")', "c.req.query('q')"]) {
      expect(hasDirectRequestInput(s)).toBe(true);
    }
    expect(hasDirectRequestInput('config.query.timeout')).toBe(false);
  });
});

describe('0.8.1 live Stripe keys are reported even with "EXAMPLE" inside', () => {
  it('keeps a live key with a real body, drops genuine placeholders', () => {
    expect(isLiveKeyDespiteExampleWord(LIVE)).toBe(true);
    expect(isExampleKeyBody(LIVE)).toBe(false);
    for (const p of [live('EXAMPLE'), live('your_key_here'), live('xxxxxxxxxxxxxxxxxxxxxxxx'), live('EXAMPLEKEY1234567890abcdef'), live('YOURSTRIPESECRETKEYGOESHERE')]) {
      expect(isLiveKeyDespiteExampleWord(p)).toBe(false);
    }
  });

  it('flags the hardcoded live key as critical', async () => {
    const out = await scanFiles({ 'server.js': `const STRIPE = '${LIVE}';\nmodule.exports = STRIPE;\n` });
    const f = out.find((x) => x.rule === 'hardcoded-secret' && x.line === 1);
    expect(f?.severity).toBe('critical');
  });

  it('does not flag a placeholder live key', async () => {
    const out = await scanFiles({ 'server.js': "const STRIPE = live('your_stripe_secret_key_here');\nconst B = live('xxxxxxxxxxxxxxxxxxxxxxxx');\n" });
    expect(out.filter((x) => x.severity === 'critical' && /secret/.test(x.rule))).toEqual([]);
  });
});
