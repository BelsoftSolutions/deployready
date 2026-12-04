import { serve } from 'https://deno.land/std/http/server.ts';
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

async function getAccessToken() {
  const r = await fetch('https://oauth2.example-cloud.test/token', { method: 'POST', body: new URLSearchParams({ grant_type: 'refresh_token', client_secret: Deno.env.get('DRIVE_CLIENT_SECRET')!, refresh_token: Deno.env.get('DRIVE_REFRESH_TOKEN')! }) });
  const data = await r.json();
  return data.access_token;
}

serve(async () => {
  const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
  const token = await getAccessToken();
  const { data } = await admin.from('records').select('*');
  await fetch('https://upload.example-cloud.test/files', { method: 'POST', headers: { Authorization: 'Bearer ' + token }, body: JSON.stringify(data) });
  return new Response(JSON.stringify({ ok: true, count: data?.length ?? 0 }));
});
