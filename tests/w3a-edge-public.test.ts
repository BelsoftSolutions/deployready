import { edgeFunctionNoAuth } from '../src/analysis/vuln/edgeFn';

const head = `import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';\n`;
const SVC = `const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n`;
const run = (name: string, body: string): string[] => edgeFunctionNoAuth(`supabase/functions/${name}/index.ts`, `${head}${SVC}Deno.serve(async (req) => { ${body} });`).map((f) => f.severity);

describe('w3a: public-by-design edge functions are not critical', () => {
  it('lead form with captcha + origin allowlist + honeypot is a warning', () => {
    const body = `const { email, token, website } = await req.json(); if (website) return new Response('ok');
      const ALLOWED_ORIGINS = ['https://example.test']; if (!ALLOWED_ORIGINS.includes(req.headers.get('origin') ?? '')) return new Response('no', { status: 403 });
      const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: JSON.stringify({ response: token }) });
      await admin.from('leads').insert({ email }); return new Response('ok');`;
    expect(run('capture-lead', body)).toEqual(['warning']);
  });
  it('a service-role insert with rate limiting through an RPC is a warning', () => {
    const body = `const { text } = await req.json(); const ok = await admin.rpc('check_rate_limit', { k: 'x' }); if (!ok) return new Response('slow', { status: 429 }); await admin.from('replies').insert({ text }); return new Response('ok');`;
    expect(run('save-note', body)).toEqual(['warning']);
  });
  it('public lead / contact / sponsor intake named functions are warnings', () => {
    const body = `const { email, name } = await req.json(); await admin.from('inquiries').insert({ email, name }); return new Response('ok');`;
    expect(run('sponsor-inquiry', body)).toEqual(['warning']);
    expect(run('submit-market-lead', body)).toEqual(['warning']);
  });
  it('cleanup / expiry sweeps are warnings', () => {
    const body = `await admin.from('holds').delete().lt('expires_at', new Date().toISOString()); return new Response('ok');`;
    expect(run('release-expired-holds', body)).toEqual(['warning']);
    expect(run('clean-expired-slots', body)).toEqual(['warning']);
  });
  it('guest checkout with rate limit is a warning', () => {
    const body = `const { sku } = await req.json(); if (isRateLimited(req)) return new Response('x', { status: 429 }); await admin.from('carts').insert({ sku }); return new Response('ok');`;
    expect(run('hold-item', body)).toEqual(['warning']);
  });
});

describe('w3a: dangerous unauthenticated functions stay critical', () => {
  it('LLM key burner stays critical even with rate limiting', () => {
    const body = `const { text } = await req.json(); const r = await fetch('https://api.openai.com/v1/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer ' + Deno.env.get('OPENAI_API_KEY') }, body: JSON.stringify({ messages: [{ role: 'user', content: text }] }) }); return new Response(await r.text());`;
    const src = `Deno.serve(async (req) => { ${body} });`;
    expect(edgeFunctionNoAuth('supabase/functions/analyze-story/index.ts', src).map((f) => f.severity)).toEqual(['critical']);
    expect(edgeFunctionNoAuth('supabase/functions/analyze-story/index.ts', `const rateLimit = 1;\n${src}`).map((f) => f.severity)).toEqual(['critical']);
  });
  it('delete-all endpoint stays critical', () => {
    expect(run('clean-all-holds', `await admin.from('holds').delete().neq('id', 0); return new Response('ok');`)).toEqual(['critical']);
    expect(run('delete-all-data', `await admin.from('items').delete().neq('id', 0); return new Response('ok');`)).toEqual(['critical']);
  });
  it('service-role query keyed by a client-supplied user id stays critical', () => {
    const body = `const { user_id } = await req.json(); const { data } = await admin.from('orders').select('*').eq('user_id', user_id); return Response.json(data);`;
    expect(run('get-orders', body)).toEqual(['critical']);
  });
  it('service-role write by name with no protection stays critical', () => {
    expect(run('update-profile', `const { id, name } = await req.json(); await admin.from('profiles').update({ name }).eq('id', id); return new Response('ok');`)).toEqual(['critical']);
  });
});

describe('w3a: unauthenticated mail relays', () => {
  const relay = (extra: string) => `const { to, subject, html } = await req.json(); ${extra} const r = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + Deno.env.get('RESEND_API_KEY') }, body: JSON.stringify({ from: 'a@example.test', to, subject, html }) }); return new Response(await r.text());`;
  const go = (name: string, b: string) => edgeFunctionNoAuth(`supabase/functions/${name}/index.ts`, `Deno.serve(async (req) => { ${b} });`);
  it('fully client-controlled recipient and body with no limits is critical', () => {
    const f = go('send-email', relay(''));
    expect(f.map((x) => x.severity)).toEqual(['critical']);
    expect(f[0]!.description).toMatch(/email relay/);
  });
  it('rate limited or fixed-recipient relays are warnings', () => {
    expect(go('send-email', relay('if (isRateLimited(req)) return new Response("x", { status: 429 });')).map((x) => x.severity)).toEqual(['warning']);
    const fixed = `const { name } = await req.json(); await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + Deno.env.get('RESEND_API_KEY') }, body: JSON.stringify({ to: 'owner@example.test', subject: 'hi ' + name }) }); return new Response('ok');`;
    expect(go('send-invitation', fixed).map((x) => x.severity)).toEqual(['warning']);
  });
  it('an authenticated relay is not reported', () => {
    expect(go('send-email', relay('await sb.auth.getUser();'))).toEqual([]);
  });
});
