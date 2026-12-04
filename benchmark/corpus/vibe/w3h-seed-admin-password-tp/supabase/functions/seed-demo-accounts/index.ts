import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
Deno.serve(async () => {
  const accounts = [{ email: 'admin@shop.example', password: 'Demo-Admin-2024!', role: 'admin' }];
  for (const a of accounts) await admin.auth.admin.createUser({ email: a.email, password: a.password, email_confirm: true });
  return new Response('ok');
});
