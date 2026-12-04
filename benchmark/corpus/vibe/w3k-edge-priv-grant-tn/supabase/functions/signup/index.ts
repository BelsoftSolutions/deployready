import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

Deno.serve(async (req) => {
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const { email, password } = await req.json();
  const ip = req.headers.get('x-forwarded-for') ?? '';
  if (!/^[^@\s]+@[^@\s]+$/.test(email) || String(password).length < 8) return new Response('bad input', { status: 400 });
  await admin.auth.admin.createUser({ email, password, email_confirm: false, app_metadata: { role: 'member' } });
  return new Response(JSON.stringify({ ok: true, ip: ip.length > 0 }));
});
