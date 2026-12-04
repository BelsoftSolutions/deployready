import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

Deno.serve(async (req) => {
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const { userId, role } = await req.json();
  await admin.auth.admin.updateUserById(userId, { app_metadata: { role } });
  return new Response(JSON.stringify({ ok: true }));
});
