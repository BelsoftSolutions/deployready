import { scanFiles, byRule } from './w2-helpers';

const sev = (f: Awaited<ReturnType<typeof scanFiles>>, rule: string): string[] => byRule(f, rule).map((x) => x.severity);

describe('w1e: next-public-secret', () => {
  it('ignores a server route that reads the name from process.env / cloudflare env / a key record', async () => {
    const f = await scanFiles({
      'app/routes/api.repo-user.ts': [
        'export async function loader({ context }: any) {',
        '  const apiKeys: any = {};',
        '  const t = apiKeys.VITE_REPO_ACCESS_TOKEN || context?.cloudflare?.env?.VITE_REPO_ACCESS_TOKEN || process.env.VITE_REPO_ACCESS_TOKEN;',
        '  return new Response(t ? "ok" : "none");',
        '}',
        '',
      ].join('\n'),
      'src/worker.ts': 'export default { fetch(req: Request, env: any) { return new Response(env.VITE_WORKER_ACCESS_TOKEN ? "y" : "n"); } };\n',
      'functions/hello.ts': 'export const onRequest = (c: any) => new Response(String(c.env.NEXT_PUBLIC_EDGE_SECRET));\n',
    });
    expect(byRule(f, 'next-public-secret')).toHaveLength(0);
  });

  it('still flags a client module that reads a public-prefixed secret', async () => {
    const f = await scanFiles({
      'src/hooks/useAi.ts': 'export const key = import.meta.env.VITE_OPENAI_API_KEY;\nexport const s = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\n',
    });
    expect(sev(f, 'next-public-secret')).toEqual(['critical', 'critical']);
  });

  it('ignores a cookie / header name string', async () => {
    const f = await scanFiles({
      'src/components/Tab.tsx': [
        "import Cookies from 'js-cookie';",
        'export function save(token: string) {',
        "  Cookies.set('VITE_SERVICE_ACCESS_TOKEN', token, { expires: 365 });",
        "  return Cookies.get('VITE_SERVICE_ACCESS_TOKEN');",
        '}',
        '',
      ].join('\n'),
    });
    expect(byRule(f, 'next-public-secret')).toHaveLength(0);
  });

  it('ignores names that are labels or config, not secrets', async () => {
    const f = await scanFiles({
      'src/lib/conf.ts': [
        'export const a = import.meta.env.VITE_GIT_TOKEN_TYPE;',
        'export const b = import.meta.env.VITE_OPENAI_API_KEY_NAME;',
        'export const c = import.meta.env.VITE_OPENAI_MAX_TOKENS;',
        'export const d = import.meta.env.VITE_STRIPE_SECRET_URL;',
        'export const e = import.meta.env.VITE_GITHUB_CLIENT_ID;',
        '',
      ].join('\n'),
    });
    expect(byRule(f, 'next-public-secret')).toHaveLength(0);
  });

  it('makes a documented VITE_*_ACCESS_TOKEN auto-connect a warning, and keeps API keys critical', async () => {
    const f = await scanFiles({
      'src/stores/conn.ts': 'export const t = import.meta.env.VITE_GIT_ACCESS_TOKEN;\nexport const k = import.meta.env.VITE_OPENAI_API_KEY;\n',
      '.env.example': 'VITE_GIT_ACCESS_TOKEN=your_token_here\n',
    });
    const hits = byRule(f, 'next-public-secret');
    expect(hits.find((x) => x.line === 1)?.severity).toBe('warning');
    expect(hits.find((x) => x.line === 2)?.severity).toBe('critical');
  });

  it('keeps an undocumented access token critical when the app has sign-in', async () => {
    const f = await scanFiles({
      'src/stores/conn.ts': 'export const t = import.meta.env.VITE_GIT_ACCESS_TOKEN;\n',
      'src/auth.ts': "import jwt from 'jsonwebtoken';\nexport const ok = (t: string) => jwt.verify(t, 'x');\n",
    });
    expect(sev(f, 'next-public-secret')).toEqual(['critical']);
  });
});

describe('w1e: sql-injection and py-sql-fstring with literal fragments', () => {
  const update = (lines: string[]): string =>
    ['async def update(rid: int, data: dict):', '    fields, vals = [], []', ...lines, '    vals.append(rid)', ''].join('\n');

  it('skips a concatenation of literal fragments with bound values', async () => {
    const f = await scanFiles({
      'api.py': update([
        '    if "name" in data:',
        '        fields.append("name = ?"); vals.append(data["name"])',
        '    if "note" in data:',
        '        fields.append("note = ?"); vals.append(data["note"])',
        '    await db.execute("UPDATE items SET " + ", ".join(fields) + " WHERE id = ?", vals)',
        '    await db.execute(f"UPDATE items SET {\', \'.join(fields)} WHERE id = ?", vals)',
      ]),
    });
    expect(byRule(f, 'sql-injection')).toHaveLength(0);
    expect(byRule(f, 'py-sql-fstring')).toHaveLength(0);
  });

  it('skips fragments built from a literal loop in a multi-line list', async () => {
    const f = await scanFiles({
      'api.py': update([
        '    for key, col in [("a", "col_a"), ("b", "col_b"),',
        '                     ("c", "col_c")]:',
        '        if key in data:',
        '            fields.append(f"{col} = ?")',
        '            vals.append(data[key])',
        '    await db.execute("UPDATE items SET " + ", ".join(fields) + " WHERE id = ?", vals)',
      ]),
    });
    expect(byRule(f, 'sql-injection')).toHaveLength(0);
  });

  it('still flags a request value concatenated into the SQL', async () => {
    const f = await scanFiles({
      'api.py': update([
        '    fields.append(f"{data[\'col\']} = ?")',
        '    await db.execute("UPDATE items SET " + ", ".join(fields) + " WHERE id = ?", vals)',
        '    await db.execute("SELECT * FROM items WHERE name = \'" + data["name"] + "\'")',
      ]),
    });
    expect(byRule(f, 'sql-injection').length).toBeGreaterThanOrEqual(1);
    expect(sev(f, 'sql-injection')).toContain('critical');
  });
});

describe('w1e: ssrf with a fixed host', () => {
  it('does not flag a constant https host with a user path after a slash', async () => {
    const f = await scanFiles({
      'api/proxy.ts': [
        'export default async function handler(req: any, res: any) {',
        "  const rest = (req.url ?? '').replace(/^\\/api\\/proxy/, '');",
        '  const target = `https://data.example.com/${rest}`;',
        '  const r = await fetch(target);',
        '  res.send(await r.text());',
        '}',
        '',
      ].join('\n'),
    });
    expect(byRule(f, 'ssrf')).toHaveLength(0);
  });

  it('still flags a user-controlled host or scheme', async () => {
    const f = await scanFiles({
      'api/a.ts': 'export default async function h(req: any, res: any) {\n  const r = await fetch(req.query.url);\n  res.send(await r.text());\n}\n',
      'api/b.ts': 'export default async function h(req: any, res: any) {\n  const r = await fetch(`https://${req.query.host}/v1`);\n  res.send(await r.text());\n}\n',
      'api/c.ts': 'export default async function h(req: any, res: any) {\n  const r = await fetch(`https://api.${req.query.region}.example.com/v1`);\n  res.send(await r.text());\n}\n',
    });
    const files = byRule(f, 'ssrf').map((x) => x.file).sort();
    expect(files).toEqual(['api/a.ts', 'api/b.ts', 'api/c.ts']);
  });
});

describe('w1e: missing-auth-route on a local tool with no auth model', () => {
  const routes = [
    'from fastapi import FastAPI',
    'app = FastAPI()',
    '@app.delete("/api/items/{iid}")',
    'async def rm(iid: int):',
    '    db.execute("DELETE FROM items WHERE id = ?", (iid,))',
    '    return {"ok": True}',
    '@app.post("/api/admin/reset")',
    'async def reset():',
    '    db.execute("DELETE FROM items")',
    '    return {"ok": True}',
    '',
  ].join('\n');

  it('caps at warning when nothing authenticates and the app is a desktop tool', async () => {
    const f = await scanFiles({ 'backend/main.py': routes, 'desktop/run.py': 'import webview\nwebview.create_window("t", "http://127.0.0.1:5000")\n' });
    const hits = byRule(f, 'missing-auth-route');
    expect(hits.length).toBeGreaterThan(0);
    expect(hits.every((h) => h.severity === 'warning')).toBe(true);
    expect(hits[0]!.title).toMatch(/no authentication at all/);
  });

  it('keeps critical when the app has an auth model but the route skips it', async () => {
    const f = await scanFiles({
      'backend/main.py': routes,
      'backend/auth.py': 'from fastapi.security import OAuth2PasswordBearer\noauth = OAuth2PasswordBearer(tokenUrl="login")\n',
      'desktop/run.py': 'print("x")\n',
    });
    expect(sev(f, 'missing-auth-route')).toContain('critical');
  });

  it('is a warning (not critical) for a plain web service with no auth model at all: no auth model, no proof', async () => {
    const f = await scanFiles({ 'backend/main.py': routes });
    expect(sev(f, 'missing-auth-route')).not.toContain('critical');
    expect(sev(f, 'missing-auth-route')).toContain('warning');
  });
});

describe('w1e: warning-level classes', () => {
  it('skips syntax-highlighter output and a static inline script in an xss sink', async () => {
    const f = await scanFiles({
      'src/Code.tsx': [
        "import { createHighlighter } from 'shiki';",
        'const hl = await createHighlighter({ themes: [], langs: [] });',
        'export const A = ({ code }: { code: string }) => <div dangerouslySetInnerHTML={{ __html: hl.codeToHtml(code, { lang: "json", theme: "x" }) }} />;',
        'const themeScript = tag`',
        "  document.documentElement.setAttribute('data-theme', localStorage.getItem('t') || 'dark');",
        '`;',
        'export const B = () => <script dangerouslySetInnerHTML={{ __html: themeScript }} />;',
        '',
      ].join('\n'),
    });
    expect(byRule(f, 'xss-sink')).toHaveLength(0);
  });

  it('still flags raw user HTML in an xss sink', async () => {
    const f = await scanFiles({ 'src/Msg.tsx': 'export const M = ({ html }: { html: string }) => <div dangerouslySetInnerHTML={{ __html: html }} />;\n' });
    expect(byRule(f, 'xss-sink').length).toBe(1);
  });

  it('does not treat token-count names as secrets', async () => {
    const f = await scanFiles({
      'src/llm.ts': ["export const info = { hasMaxTokens: 'maxTokens' in params, tokenizer: 'cl100k' };", "export const o = { maxTokens: 'maxTokens' };", ''].join('\n'),
    });
    expect(byRule(f, 'possible-hardcoded-secret')).toHaveLength(0);
  });

  it('py-weak-hash: dedup / usedforsecurity=False are not warnings, a password hash is', async () => {
    const f = await scanFiles({
      'dedup.py': 'import hashlib\ndef fp(t):\n    return hashlib.sha1(" ".join(tokens(t)).encode()).hexdigest()\n',
      'etag.py': 'import hashlib\ndef etag(b):\n    return hashlib.md5(b,\n        usedforsecurity=False).hexdigest()\n',
      'login.py': 'import hashlib\ndef store(password):\n    return hashlib.md5(password.encode()).hexdigest()\n',
    });
    const w = byRule(f, 'py-weak-hash').filter((x) => x.severity === 'warning').map((x) => x.file);
    expect(w).toEqual(['login.py']);
  });

  it('py-pickle-loads: a local file the app opens is info, bytes from elsewhere stay a warning', async () => {
    const f = await scanFiles({
      'cache.py': 'import pickle\ndef load(path):\n    with open(path, "rb") as fh:\n        return pickle.load(fh)\n',
      'api.py': 'import pickle\nfrom flask import request\ndef h():\n    return pickle.loads(request.data)\n',
    });
    const by = Object.fromEntries(byRule(f, 'py-pickle-loads').map((x) => [x.file, x.severity]));
    expect(by['cache.py']).toBe('info');
    expect(by['api.py']).toBe('warning');
  });

  it('py-requests-noverify: a parameter default is info, a hardcoded call stays critical', async () => {
    const f = await scanFiles({
      'a.py': 'import requests\ndef fetch(url, verify=False):\n    return requests.get(url, verify=verify)\n',
      'b.py': 'import requests\nr = requests.get("https://x.example", verify=False)\n',
    });
    const by = Object.fromEntries(byRule(f, 'py-requests-noverify').map((x) => [x.file, x.severity]));
    expect(by['a.py']).toBe('info');
    expect(by['b.py']).toBe('critical');
  });

  it('env-not-ignored: skips a committed .env.test of dummy values, flags a real secret there', async () => {
    const { scanTrackedFiles } = await import('./w2-helpers');
    const dummy = await scanTrackedFiles({
      'server/.env.test': 'DATABASE_URL="postgresql://postgres:pw@localhost:5432/app_test"\nAUTH_SECRET="test-secret-do-not-use-in-production"\n',
    });
    expect(byRule(dummy, 'env-not-ignored')).toHaveLength(0);
    const real = await scanTrackedFiles({ 'server/.env.test': 'AUTH_SECRET="' + 'q9Zx'.repeat(8) + '"\n' });
    expect(byRule(real, 'env-not-ignored').length).toBe(1);
  });
});
