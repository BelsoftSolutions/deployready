import { edgeFunctionNoAuth } from '../src/analysis/vuln/edgeFn';
import { edgeAuthVerdict, hasAuthLikeConstruct, nameHasAuthWord } from '../src/analysis/vuln/edgeAuth';

const run = (name: string, source: string): string[] => edgeFunctionNoAuth(`supabase/functions/${name}/index.ts`, source).map((f) => `${f.rule}:${f.severity}`);

const fn = (opts: { clientOpts?: string; imports?: string; before?: string; body?: string }): string => `import { serve } from 'https://deno.land/std/http/server.ts';
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
${opts.imports ?? ''}
serve(async (req) => {
  ${opts.before ?? ''}
  const { recordId } = await req.json();
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!${opts.clientOpts ?? ''});
  const { data } = await admin.from('records').select('*').eq('id', recordId).single();
  ${opts.body ?? "await admin.from('records').update({ generated: true }).eq('id', recordId);"}
  return new Response(JSON.stringify({ ok: true }));
});`;

describe('w3i edge-function-no-auth: auth-like names are whole words and real checks', () => {
  it('a service client built with auth options (persistSession: false) is not a caller check', () => {
    expect(run('generate-devis', fn({ clientOpts: ', { auth: { persistSession: false, autoRefreshToken: false } }' }))).toEqual(['edge-function-no-auth:critical']);
  });
  it('imports with auth-ish substrings are not a guard (controller, remember, tokenize, template, document, facture)', () => {
    for (const imp of ["import { controller } from './controller.ts'; controller();", "import { remember } from './memo.ts'; remember();", "import { tokenizeText } from './t.ts'; tokenizeText('x');", "import { renderDocTemplate, buildFactureTpl } from './tpl.ts'; renderDocTemplate(); buildFactureTpl();"]) {
      expect(run('generate-doc-pdf', fn({ imports: imp }))).toEqual(['edge-function-no-auth:critical']);
    }
  });
  it('a secret env name read for an outbound call is not a caller check', () => {
    expect(run('purge-expired-records', fn({ before: "const k = Deno.env.get('API_SECRET'); await fetch('https://api.example-vendor.net/x', { headers: { 'x-key': k! } });" }))).toEqual(['edge-function-no-auth:critical']);
    expect(run('rgpd-export', fn({ before: "const s = Deno.env.get('INTERNAL_SECRET');", body: "await admin.from('records').delete().eq('id', recordId);" }))).toEqual(['edge-function-no-auth:critical']);
  });
  it('a header that is only read is not a check', () => {
    expect(run('generate-article', fn({ before: "const key = req.headers.get('x-api-key'); console.log(key);" }))).toEqual(['edge-function-no-auth:critical']);
  });

  it('must still recognise real caller checks', () => {
    expect(run('generate-devis', fn({ before: "const { data: { user } } = await createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!, { global: { headers: { Authorization: req.headers.get('Authorization')! } } }).auth.getUser(); if (!user) return new Response('no', { status: 401 });" }))).toEqual([]);
    expect(run('purge-expired', fn({ before: "if (req.headers.get('x-cron-secret') !== Deno.env.get('CRON_SECRET')) return new Response('no', { status: 401 });" }))).toEqual([]);
    expect(run('rgpd-export', fn({ imports: "import { requireAdmin } from '../_shared/auth.ts';", before: 'await requireAdmin(req);' }))).toEqual([]);
    expect(run('gen', fn({ before: "const got = req.headers.get('x-app-secret'); if (got !== Deno.env.get('APP_SECRET')) return new Response('no', { status: 401 });" }))).toEqual([]);
  });

  it('nameHasAuthWord splits camelCase and snake_case', () => {
    expect(nameHasAuthWord('requireStaff')).toBe(true);
    expect(nameHasAuthWord('get_user_role')).toBe(true);
    expect(nameHasAuthWord('controller')).toBe(false);
    expect(nameHasAuthWord('renderDocTemplate')).toBe(false);
    expect(hasAuthLikeConstruct("createClient(u, k, { auth: { persistSession: false } })")).toBe(false);
    expect(hasAuthLikeConstruct("createClient(u, k, { auth: { token } })")).toBe(true);
  });
});

describe('w3i edge-function-token-vending: only a token returned in the response counts', () => {
  const backup = (ret: string): string => `import { serve } from 'https://deno.land/std/http/server.ts';
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
async function getAccessToken() {
  const r = await fetch('https://oauth2.example-cloud.net/token', { method: 'POST', body: new URLSearchParams({ grant_type: 'refresh_token', client_secret: Deno.env.get('DRIVE_CLIENT_SECRET')!, refresh_token: Deno.env.get('DRIVE_REFRESH_TOKEN')! }) });
  const data = await r.json();
  return data.access_token;
}
serve(async (req) => {
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const token = await getAccessToken();
  await fetch('https://upload.example-cloud.net/files', { method: 'POST', headers: { Authorization: 'Bearer ' + token } });
  ${ret}
});`;
  it('a scheduled backup that uses a token internally is no-auth, not token vending', () => {
    const v = edgeAuthVerdict('scheduled-backup', backup("return new Response(JSON.stringify({ ok: true, files: 3 }));"));
    expect(v?.kind).toBe('no-auth');
  });
  it('a function that returns the token in its response is still token vending', () => {
    expect(edgeAuthVerdict('drive-token', backup('return new Response(JSON.stringify({ access_token: token }));'))?.kind).toBe('token-vending');
    expect(edgeAuthVerdict('drive-token', backup('return Response.json({ ok: true, token: await getAccessToken(), access_token: token });'))?.kind).toBe('token-vending');
  });
});

describe('w3i edge: header compared through a local helper, public sign-up flow', () => {
  it('a secret header read into a variable and passed to a local match helper is a guard', () => {
    const src = `function secretMatches(a: string, b: string) { return a === b; }
Deno.serve(async (req) => {
  const expected = Deno.env.get('X'), provided = (req.headers.get('x-worker-secret') || '').trim();
  if (!secretMatches(provided, expected)) return new Response('no', { status: 401 });
  const admin = createClient(url, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  await admin.from('jobs').update({ a: 1 }).eq('id', 1);
  return new Response('ok');
});`;
    expect(edgeAuthVerdict('job-runner', src)?.severity ?? 'none').not.toBe('critical');
  });
  it('a sign-up function that reads a one-time code from the body is a public flow, not critical', () => {
    const src = `Deno.serve(async (req) => {
  const body = await req.json();
  const code = String(body.code || '');
  const admin = createClient(url, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  await admin.auth.admin.createUser({ email: body.email });
  return new Response('ok');
});`;
    expect(edgeAuthVerdict('phone-signup', src)?.severity).toBe('info');
  });
});
