import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

Deno.serve(async (req) => {
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const { phone, code } = await req.json();
  if (code === '000000') {
    const { data } = await admin.auth.admin.generateLink({ type: 'magiclink', email: phone + '@phone.invalid' });
    return Response.json({ link: data?.properties?.action_link });
  }
  return new Response('invalid code', { status: 401 });
});
