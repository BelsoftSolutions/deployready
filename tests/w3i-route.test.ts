import { scanFiles, byRule } from './w2-helpers';

const NEXT = { 'package.json': JSON.stringify({ dependencies: { next: '14.0.0', react: '18.0.0' } }) };
const routeSev = async (files: Record<string, string>): Promise<string[]> => byRule(await scanFiles({ ...NEXT, ...files }), 'missing-auth-route').map((f) => `${f.file}:${f.severity}`);

const ADMIN_CLIENT = `import { createClient } from '@supabase/supabase-js';
const supabaseAdmin = createClient(process.env.NEXT_PUBLIC_SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);
`;
const AUTH_MODEL = { 'lib/auth.ts': "import { getServerSession } from 'next-auth';\nexport const session = () => getServerSession();\n" };

describe('w3i missing-auth-route: destructive service-role write keyed by a client id is critical', () => {
  it('DELETE by an id from the JSON body', async () => {
    const r = await routeSev({
      'app/api/messages/delete/route.ts': `${ADMIN_CLIENT}export async function DELETE(request: Request) {
  const { id } = await request.json();
  const { error } = await supabaseAdmin.from('contact_messages').delete().eq('id', id);
  return Response.json({ ok: !error });
}`,
      ...AUTH_MODEL,
    });
    expect(r).toEqual(['app/api/messages/delete/route.ts:critical']);
  });
  it('POST that updates by a query-string id, in an app with no auth at all', async () => {
    const r = await routeSev({
      'app/api/messages/archive/route.ts': `${ADMIN_CLIENT}export async function POST(request: Request) {
  const id = new URL(request.url).searchParams.get('id');
  await supabaseAdmin.from('contact_messages').update({ archived: true }).eq('id', id);
  return Response.json({ ok: true });
}`,
    });
    expect(r).toEqual(['app/api/messages/archive/route.ts:critical']);
  });
  it('route params in a pages/api handler', async () => {
    const r = await routeSev({
      'pages/api/messages/[id].ts': `${ADMIN_CLIENT}export default async function handler(req, res) {
  if (req.method === 'DELETE') { await supabaseAdmin.from('messages').delete().eq('id', req.query.id); return res.json({ ok: true }); }
  res.status(405).end();
}`,
    });
    expect(r).toEqual(['pages/api/messages/[id].ts:critical']);
  });

  it('stays quiet when the handler looks at the caller', async () => {
    const r = await routeSev({
      'app/api/messages/delete/route.ts': `${ADMIN_CLIENT}import { auth } from '@/lib/auth';
export async function DELETE(request: Request) {
  const session = await auth();
  if (!session?.user) return new Response('no', { status: 401 });
  const { id } = await request.json();
  await supabaseAdmin.from('contact_messages').delete().eq('id', id);
  return Response.json({ ok: true });
}`,
    });
    expect(r).toEqual([]);
  });
  it('is not critical without a service-role client or without a client-supplied id', async () => {
    const withUserClient = await routeSev({
      'app/api/messages/delete/route.ts': `import { createClient } from '@/lib/supabase/server';
export async function DELETE(request: Request) {
  const supabase = createClient();
  const { id } = await request.json();
  await supabase.from('contact_messages').delete().eq('id', id);
  return Response.json({ ok: true });
}`,
      ...AUTH_MODEL,
    });
    expect(withUserClient.some((x) => x.endsWith(':critical'))).toBe(false);
    const fixedKey = await routeSev({
      'app/api/cron/purge/route.ts': `${ADMIN_CLIENT}export async function DELETE() {
  await supabaseAdmin.from('messages').delete().lt('created_at', new Date(Date.now() - 86400000).toISOString());
  return Response.json({ ok: true });
}`,
      ...AUTH_MODEL,
    });
    expect(fixedKey.some((x) => x.endsWith(':critical'))).toBe(false);
  });
});
