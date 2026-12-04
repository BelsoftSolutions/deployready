import { analyzeJs } from '../src/analysis/payments/js';
import { workflowFindings } from '../src/analysis/supplychain/workflowRules';
import { scanFirebaseRules } from '../src/firebase/rules';
import { analyzeSupabaseObjects } from '../src/analysis/postgres/deep';
import { replayMigrations } from '../src/analysis/postgres/model';
import { analyzeEdgeFunctions, parseFunctionsToml } from '../src/supabase/edgeFunctions';

describe('w1c: payment-entitlement-on-redirect ignores logging / analytics writes', () => {
  const ent = (table: string, body: string) =>
    analyzeJs(
      'supabase/functions/create-payment/index.ts',
      `import Stripe from 'https://esm.sh/stripe@14';
const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY'));
Deno.serve(async (req) => {
  const session = await stripe.checkout.sessions.create({ mode: 'payment', success_url: 'https://x.dev/ok?session_id={CHECKOUT_SESSION_ID}' });
  await supabaseAdmin.from('${table}').insert(${body});
  return Response.json({ url: session.url });
});`,
    ).filter((h) => h.rule === 'payment-entitlement-on-redirect').length;
  it('security_events / analytics rows grant nothing', () => {
    expect(ent('security_events', "{ user_id: user.id, event_type: 'payment_initiated', plan: 'pro' }")).toBe(0);
    expect(ent('analytics_sessions', '{ events_count: 1, active: true }')).toBe(0);
  });
  it('an entitlement write from the redirect still fires', () => {
    expect(ent('profiles', "{ plan: 'premium', is_pro: true }")).toBe(1);
  });
});

describe('w1c: gha-script-injection', () => {
  const wf = (run: string, inputs = '') => `name: d\non:\n  workflow_dispatch:\n    inputs:\n      target:\n        type: string\n${inputs}jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          ${run}\n`;
  const sev = (src: string) => workflowFindings('.github/workflows/d.yml', src).filter((f) => f.rule === 'gha-script-injection').map((f) => f.severity);
  it('an input with a literal default or a repo variable default is info', () => {
    expect(sev(wf('TARGET="${{ github.event.inputs.target || \'all\' }}"'))).toEqual(['info']);
    expect(sev(wf('P="${{ vars.PROJECT || \'default\' }}"'))).toEqual([]);
  });
  it('a free-text input without a default stays a warning; PR title stays critical', () => {
    expect(sev(wf('echo "${{ github.event.inputs.target }}"'))).toEqual(['warning']);
    expect(sev(`name: x\non: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "\${{ github.event.pull_request.title }}"\n`)).toEqual(['critical']);
  });
});

describe('w1c: firebase-rules-open-read', () => {
  const rule = (name: string) =>
    scanFirebaseRules('firestore.rules', `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /${name}/{id} {\n      allow read: if true;\n      allow write: if request.auth != null;\n    }\n  }\n}\n`)
      .filter((f) => f.rule === 'firebase-rules-open-read')
      .map((f) => f.severity);
  it('public content collections are info; user data keeps the warning', () => {
    expect(rule('threats')).toEqual(['info']);
    expect(rule('featureFlags')).toEqual(['info']);
    expect(rule('public_posts')).toEqual(['info']);
    expect(rule('profiles')).toEqual(['warning']);
    expect(rule('orders')).toEqual(['warning']);
    expect(rule('misc_things')).toEqual(['warning']);
  });
});

describe('w1c: security-definer-exposed', () => {
  const sd = (body: string, returns = 'boolean') =>
    analyzeSupabaseObjects(
      replayMigrations([{ relPath: 'supabase/migrations/001.sql', source: `create table public.items (id int, owner uuid);\nalter table public.items enable row level security;\ncreate function public.f(p text) returns ${returns} language plpgsql security definer set search_path = '' as $$ begin ${body} end $$;` }]),
      { supabase: true },
    )
      .filter((i) => i.rule === 'security-definer-exposed')
      .map((i) => i.severity);
  it('pure and metadata-only functions are info', () => {
    expect(sd('return length(p) >= 12 and p ~ \'[0-9]\';')).toEqual(['info']);
    expect(sd('return exists (select 1 from information_schema.routines where routine_schema = \'public\');')).toEqual(['info']);
    expect(sd('return exists (select 1 from pg_proc where proname = p);')).toEqual(['info']);
  });
  it('a function that reads an application table stays a warning', () => {
    expect(sd('return exists (select 1 from auth.users where email = p);')).toEqual(['warning']);
  });
});

describe('w1c: edge-function-no-auth severity', () => {
  const SERVICE = "const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n";
  const run = (name: string, src: string) =>
    analyzeEdgeFunctions('supabase/config.toml', parseFunctionsToml(`[functions.${name}]\nverify_jwt = false\n`), [{ relPath: `supabase/functions/${name}/index.ts`, source: SERVICE + src }]).findings.map((f) => f.severity);
  it('unsubscribe / callback / webhook-by-name and token-link flows are info', () => {
    expect(run('handle-email-unsubscribe', "Deno.serve(async (req) => { const token = new URL(req.url).searchParams.get('token'); await admin.from('t').update({ used: true }).eq('token', token); return new Response('ok'); });")).toEqual(['info']);
    expect(run('oauth-callback', "Deno.serve(async (req) => { const state = new URL(req.url).searchParams.get('state'); await admin.from('c').insert({ state }); return new Response('ok'); });")).toEqual(['info']);
    expect(run('create-order', "Deno.serve(async (req) => { const { code } = await req.json(); if (!rateLimit(req)) return new Response('no', { status: 429 }); await admin.from('orders').insert({ code }); return new Response('ok'); });")).toEqual(['info']);
  });
  it('a service-role AI / cron / tracking function with no check stays critical', () => {
    expect(run('ai-summarize', "Deno.serve(async (req) => { const { text } = await req.json(); await admin.from('summaries').insert({ text }); return new Response('ok'); });")).toEqual(['critical']);
    expect(run('track-event', "Deno.serve(async (req) => { const e = await req.json(); await admin.from('events').insert(e); return new Response('ok'); });")).toEqual(['critical']);
    expect(run('nightly-cleanup', "Deno.serve(async () => { await admin.from('sessions').delete().lt('exp', new Date()); return new Response('ok'); });")).toEqual(['critical']);
  });
  it('a guest checkout by name without any proof is a warning, not critical', () => {
    expect(run('guest-checkout', "Deno.serve(async (req) => { const b = await req.json(); await admin.from('orders').insert(b); return new Response('ok'); });")).toEqual(['warning']);
  });
});
