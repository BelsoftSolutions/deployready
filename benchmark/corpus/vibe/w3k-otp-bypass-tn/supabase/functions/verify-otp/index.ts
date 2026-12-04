import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

Deno.serve(async (req) => {
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const { phone, code } = await req.json();
  const { data: row } = await admin.from('otp_codes').select('code, expires_at').eq('phone', phone).single();
  if (!row || row.code !== code || new Date(row.expires_at) < new Date()) return new Response('invalid code', { status: 401 });
  await admin.from('otp_codes').delete().eq('phone', phone);
  const { data } = await admin.auth.admin.generateLink({ type: 'magiclink', email: phone + '@phone.invalid' });
  return Response.json({ link: data?.properties?.action_link });
});
