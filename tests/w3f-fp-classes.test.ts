import { secretHandout } from '../src/analysis/vuln/handoutGate';
import { edgeFunctionNoAuth } from '../src/analysis/vuln/edgeFn';
import { handlerDisabled } from '../src/analysis/vuln/edgeAuth';
import { HistoryParser } from '../src/secrets/history';
import { capRepeatedCriticals } from '../src/analysis/groupNotes';
import { makeFinding } from '../src/utils/finding';
import { scanFiles, byRule } from './w2-helpers';

const P = 'supabase/functions/demo-fn/index.ts';
const KEYENV = 'GEMINI_' + 'API_KEY';
const sev = (src: string, name = 'demo-fn') => edgeFunctionNoAuth(`supabase/functions/${name}/index.ts`, src).map((f) => f.severity);

describe('w3f: secret-handout needs the value, not the name', () => {
  it('error text naming the env var is not a handout', () => {
    const src = `Deno.serve(async (req) => {
  const key = Deno.env.get('${KEYENV}');
  if (!key) return new Response(JSON.stringify({ error: '${KEYENV} not configured' }), { status: 500 });
  return new Response('ok');
});`;
    expect(secretHandout(P, src)).toHaveLength(0);
    const tpl = src.replace("'" + KEYENV + " not configured'", '`' + KEYENV + ' is missing`');
    expect(secretHandout(P, tpl)).toHaveLength(0);
  });
  it('returning the value still fires', () => {
    const src = `Deno.serve(async (req) => {
  const key = Deno.env.get('${KEYENV}');
  return new Response(JSON.stringify({ key }));
});`;
    expect(secretHandout(P, src)).toHaveLength(1);
    expect(secretHandout(P, `Deno.serve(() => new Response(Deno.env.get('${KEYENV}')));`)).toHaveLength(1);
  });
});

describe('w3f: edge-function-no-auth', () => {
  const svc = `const sb = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);`;
  it('imported or local guard helpers count as caller checks', () => {
    for (const helper of ['isAuthorizedCronCall', 'isAuthorizedJobCall', 'checkAdminAuth', 'verifyCronRequest', 'hasValidSecret']) {
      const src = `import { ${helper} } from '../_shared/guards.ts';\n${svc}\nDeno.serve(async (req) => {\n  if (!${helper}(req)) return new Response('no', { status: 401 });\n  await sb.from('jobs').delete().eq('done', true);\n  return new Response('ok');\n});`;
      expect(sev(src, 'nightly-sweep')).toEqual([]);
    }
    const local = `${svc}\nfunction isAuthorizedCronCall(req: Request) { return req.headers.get('x-k') === Deno.env.get('K'); }\nDeno.serve(async (req) => {\n  if (!isAuthorizedCronCall(req)) return new Response('no', { status: 401 });\n  await sb.from('jobs').delete().eq('done', true);\n  return new Response('ok');\n});`;
    expect(sev(local, 'nightly-sweep')).toEqual([]);
  });
  it('a handler that returns 410 before any logic is info (dead code)', () => {
    const src = `${svc}\nDeno.serve(async (req) => {\n  return new Response(JSON.stringify({ error: 'function disabled' }), { status: 410 });\n  const { id } = await req.json();\n  await sb.from('orders').delete().eq('id', id);\n});`;
    expect(handlerDisabled(src)).toBe(true);
    expect(sev(src, 'old-cleanup')).toEqual(['info']);
    const live = src.replace("return new Response(JSON.stringify({ error: 'function disabled' }), { status: 410 });", "if (req.method === 'GET') return new Response('disabled', { status: 410 });");
    expect(handlerDisabled(live)).toBe(false);
  });
  it('service-role read without client-driven access is a warning, a client-keyed write stays critical', () => {
    const fixedJob = `${svc}\nDeno.serve(async () => {\n  const { data } = await sb.from('reports').select('kind');\n  return new Response(JSON.stringify(data));\n});`;
    expect(sev(fixedJob, 'build-report')).toEqual(['warning']);
    const keyed = `${svc}\nDeno.serve(async (req) => {\n  const { order_id } = await req.json();\n  await sb.from('orders').update({ paid: true }).eq('id', order_id);\n  return new Response('ok');\n});`;
    expect(sev(keyed, 'mark-thing')).toEqual(['critical']);
  });
  it('a send-email function with a client-controlled recipient and no check is critical even with a sign-up-like name', () => {
    const src = `Deno.serve(async (req) => {
  const { to, subject, html } = await req.json();
  const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + Deno.env.get('RESEND_API_KEY') }, body: JSON.stringify({ to, subject, html }) });
  return new Response(await r.text());
});`;
    expect(sev(src, 'send-confirmation-email')).toEqual(['critical']);
    const sms = `Deno.serve(async (req) => {
  const { phone, message } = await req.json();
  await fetch('https://api.twilio.com/2010-04-01/Accounts/x/Messages.json', { method: 'POST', headers: { Authorization: 'Basic ' + Deno.env.get('TWILIO_AUTH_TOKEN') }, body: new URLSearchParams({ To: phone, Body: message }) });
  return new Response('sent');
});`;
    expect(sev(sms, 'send-sms')).toEqual(['critical']);
    const guarded = `import { requireUser } from '../_shared/auth.ts';\n` + src.replace('Deno.serve(async (req) => {', 'Deno.serve(async (req) => {\n  await requireUser(req);');
    expect(sev(guarded, 'send-confirmation-email')).toEqual([]);
  });
});

describe('w3f: public-by-design keys in git history', () => {
  const feed = (file: string, line: string) => {
    const p = new HistoryParser();
    for (const l of ['\x01abc1234', `+++ b/${file}`, `+${line}`]) p.feed(l);
    return p.hits;
  };
  const rnd = (n: number) => 'Zq8vK2mXr9TpLw4Hn7Bc5dFgJ3sA1eY6uIoP0'.repeat(3).slice(0, n);
  it('Firebase web key, Shopify storefront token, Supabase anon JWT and PostHog key are not reported', () => {
    expect(feed('src/firebase.ts', `  apiKey: "AIza${rnd(35)}", authDomain: "x.firebaseapp.com",`)).toHaveLength(0);
    expect(feed('lib/shopify.ts', `const STOREFRONT_ACCESS_TOKEN = "${rnd(32).toLowerCase()}";`)).toHaveLength(0);
    const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const anon = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ role: 'anon', iss: 'supabase' })}.${rnd(43)}`;
    expect(feed('src/client.ts', `const SUPABASE_ANON_KEY = "${anon}";`)).toHaveLength(0);
    expect(feed('src/analytics.ts', `const POSTHOG_KEY = "phc_${rnd(30)}";`)).toHaveLength(0);
  });
  it('real secrets still fire (service-role JWT, a Gemini-style key, a provider secret key)', () => {
    const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
    const svc = `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ role: 'service_role', iss: 'supabase' })}.${rnd(43)}`;
    expect(feed('src/admin.ts', `const SUPABASE_SERVICE_ROLE_KEY = "${svc}";`).length).toBeGreaterThan(0);
    expect(feed('src/ai.ts', `const GEMINI_KEY = "AIza${rnd(35)}";`).length).toBeGreaterThan(0);
    expect(feed('src/pay.ts', `const key = "sk_${'live_'}${rnd(24)}";`).length).toBeGreaterThan(0);
  });
});

describe('w3f: dominance cap', () => {
  const mk = (rule: string, file: string, i: number) => makeFinding({ rule, title: `t${i}`, severity: 'critical', category: 'security', source: 'static', file, line: i, description: 'd', recommendation: 'r' });
  it('secrets are exempt from the per-rule cap until one app has more than 25 criticals, then capped per rule+directory', () => {
    const few = Array.from({ length: 9 }, (_, i) => mk('hardcoded-secret', 'db/migrations/a.sql', i + 1));
    capRepeatedCriticals(few);
    expect(few.filter((f) => f.severity === 'critical')).toHaveLength(9);
    const many = [
      ...Array.from({ length: 12 }, (_, i) => mk('hardcoded-secret', 'db/migrations/a.sql', i + 1)),
      ...Array.from({ length: 3 }, (_, i) => mk('hardcoded-secret', 'src/other.ts', i + 1)),
      ...Array.from({ length: 12 }, (_, i) => mk('rls-permissive-policy', `db/m${i}.sql`, 1)),
    ];
    capRepeatedCriticals(many);
    const crit = many.filter((f) => f.severity === 'critical');
    expect(crit.filter((f) => f.file === 'db/migrations/a.sql')).toHaveLength(3);
    expect(crit.filter((f) => f.file === 'src/other.ts')).toHaveLength(3);
    expect(many.some((f) => f.note && /rotate every one/.test(f.description))).toBe(true);
  });
});

describe('w3f: xss, password gate, widget tokens, auth layouts', () => {
  const crit = (f: { severity: string }[]) => f.filter((x) => x.severity === 'critical').length;
  it('error text, local escapers and config globals are not critical sinks', async () => {
    const f = await scanFiles({
      'src/main.js': `window.addEventListener('error', function (error) {\n  document.getElementById('root').innerHTML = '<pre>' + error.message + '</pre>';\n});\n`,
      'src/list.js': `function cleanText(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;'); }\nfunction draw(items) {\n  document.getElementById('x').innerHTML = items.map(function (i) { return '<li>' + cleanText(i.name) + '</li>'; }).join('');\n}\nfetch('/api/items').then(function (r) { return r.json(); }).then(draw);\n`,
      'src/cfg.js': `document.getElementById('t').innerHTML = '<h1>' + window.SITE_CONFIG.title + '</h1>';\n`,
      'src/bad.js': `fetch('/api/items').then(function (r) { return r.json(); }).then(function (d) { document.getElementById('y').innerHTML = '<li>' + d.name + '</li>'; });\n`,
    });
    const x = byRule(f, 'xss-sink');
    for (const file of ['src/main.js', 'src/list.js', 'src/cfg.js']) expect(crit(x.filter((y) => y.file === file))).toBe(0);
    expect(x.filter((y) => y.file === 'src/bad.js').length).toBeGreaterThan(0);
  });
  it('UI label constants are not a hardcoded password gate', async () => {
    const f = await scanFiles({
      'src/App.jsx': `import { useState } from 'react';\nconst PASSWORD_LABEL = 'Enter your password';\nconst ADMIN_PASSWORD = 'Sup3rS3cret-gate';\nexport default function App() {\n  const [password, setPassword] = useState('');\n  return <div>{PASSWORD_LABEL}{password === ADMIN_PASSWORD ? 'in' : 'out'}<input value={password} onChange={(e) => setPassword(e.target.value)} /></div>;\n}\n`,
    });
    const h = byRule(f, 'hardcoded-secret').filter((x) => x.severity === 'critical');
    expect(h).toHaveLength(1);
    expect(h[0]!.line).toBe(3);
  });
  it('test-file and widget-token literals are not warnings', async () => {
    const f = await scanFiles({
      'supabase/functions/x/dispatch_test.ts': `const adminPassword = "Zq8vK2mXr9TpLw4Hn7Bc";\n`,
      'src/ProductReviews.tsx': `const reviewsWidgetToken = "Zq8vK2mXr9TpLw4Hn7Bc5dFg";\nexport const W = () => <div data-token={reviewsWidgetToken} />;\n`,
      'src/real.ts': `const apiSecret = "Zq8vK2mXr9TpLw4Hn7Bc5dFg";\n`,
    });
    const p = byRule(f, 'possible-hardcoded-secret').filter((x) => x.severity === 'warning').map((x) => x.file);
    expect(p).toEqual(['src/real.ts']);
  });
  it('a parent layout that redirects covers pages below it', async () => {
    const f = await scanFiles({
      'package.json': '{"dependencies":{"next":"14.0.0","@supabase/ssr":"1"}}',
      'app/(app)/layout.tsx': `import { redirect } from 'next/navigation';\nexport default async function L({ children }) {\n  const user = await getUser();\n  if (!user) return redirect('/login');\n  return <>{children}</>;\n}\n`,
      'app/(app)/dash/settings/page.tsx': `export default function P() { return <div/>; }\n`,
      'lib/x.ts': `export const requireUser = () => {};\n`,
    });
    expect(byRule(f, 'missing-auth-route').filter((x) => /settings/.test(x.file ?? ''))).toHaveLength(0);
  });
});
