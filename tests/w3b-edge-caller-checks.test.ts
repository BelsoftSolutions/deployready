import { edgeFunctionNoAuth } from '../src/analysis/vuln/edgeFn';

const head = `import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';\nconst admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);\n`;
const run = (name: string, body: string): string[] =>
  edgeFunctionNoAuth(`supabase/functions/${name}/index.ts`, `${head}Deno.serve(async (req) => { ${body} });`).map((f) => f.severity);
const WRITE = `await admin.from('posts').insert({ a: 1 }); return new Response('ok');`;

describe('w3b: a caller check of any common shape means no critical', () => {
  it('custom secret header compared with a vault value', () => {
    expect(run('ingest-a', `const got = req.headers.get('x-app-secret'); const { data: s } = await admin.rpc('vault_get_secret', { n: 'app' }); if (!got || got !== s) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual([]);
  });
  it('constant-time compare of an x-*-key header', () => {
    expect(run('ingest-b', `const k = req.headers.get('x-cf-key') ?? ''; const expected = await getVaultSecret('cf'); if (!constantTimeEqual(k, expected)) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual([]);
  });
  it('X-Ingest-Secret compared to a module constant', () => {
    expect(run('ingest-c', `if (req.headers.get('X-Ingest-Secret') !== INGEST_SECRET) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual([]);
  });
  it('an internal token validator helper', () => {
    expect(run('ingest-d', `const ok = validateInternalToken(req, expectedSecret); if (!ok) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual([]);
  });
  it('an HMAC verifier on a signature header', () => {
    expect(run('notify', `const sig = req.headers.get('x-notify-signature'); const key = Deno.env.get('NOTIFY_ACTION_KEY'); if (!key) return new Response('x', { status: 503 }); if (!await verifyHmac(await req.text(), sig, key)) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual([]);
  });
  it('service-role bearer equality', () => {
    expect(run('ingest-e', `const callerIsServiceRole = (req.headers.get('authorization') ?? '') === 'Bearer ' + SERVICE_KEY; if (!callerIsServiceRole) return new Response('no'); ${WRITE}`)).toEqual([]);
  });
});

describe('w3b: a header that is read but never compared is not a check', () => {
  it('reading x-app-secret without comparing it is not an auth construct (critical, w3i)', () => {
    expect(run('ingest-f', `const got = req.headers.get('x-app-secret'); console.log(got); ${WRITE}`)).toEqual(['critical']);
    expect(run('ingest-f2', `const got = req.headers.get('x-app-secret'); if (got !== expectedSecret) return new Response('no', { status: 401 }); ${WRITE}`)).toEqual([]);
  });
  it('a verifier-looking word without a rejection is not a check', () => {
    expect(run('ingest-g', `const note = 'checkToken later'; ${WRITE}`)).toEqual(['critical']);
  });
});

describe('w3b: per-IP rate limit plus input validation on a paid API is a warning', () => {
  const tts = (guard: string) => `${guard} const { text } = await req.json(); const r = await fetch('https://api.openai.com/v1/audio/speech', { method: 'POST', headers: { Authorization: 'Bearer ' + Deno.env.get('OPENAI_API_KEY') }, body: JSON.stringify({ input: text }) }); return new Response(r.body);`;
  it('ip-keyed limit + length cap -> warning', () => {
    const g = `const ip = req.headers.get('x-forwarded-for') ?? 'x'; await assertAiRateLimit(ip); const peek = await req.clone().json(); if (!peek.text || peek.text.length > 500) return new Response('bad', { status: 400 });`;
    expect(run('speak', tts(g))).toEqual(['warning']);
  });
  it('rate limit alone (no IP key, no validation) stays critical', () => {
    expect(run('speak2', tts(`await assertAiRateLimit('global');`))).toEqual(['critical']);
  });
  it('no limit at all stays critical', () => {
    expect(run('speak3', tts(''))).toEqual(['critical']);
  });
  it('client-keyed service-role write stays critical even with a rate limit', () => {
    expect(run('rename', `const ip = req.headers.get('x-forwarded-for'); await checkRateLimit(ip); const { userId, name } = await req.json(); if (name.length > 50) return new Response('x'); await admin.from('profiles').update({ name }).eq('user_id', userId); return new Response('ok');`)).toEqual(['critical']);
  });
});
