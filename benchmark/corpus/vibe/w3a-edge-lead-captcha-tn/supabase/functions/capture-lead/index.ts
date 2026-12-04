import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';
const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);
const ALLOWED_ORIGINS = ['https://app.example.test'];
Deno.serve(async (req) => {
  if (!ALLOWED_ORIGINS.includes(req.headers.get('origin') ?? '')) return new Response('forbidden', { status: 403 });
  const { email, token, website } = await req.json();
  if (website) return new Response('ok'); // honeypot
  const v = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: new URLSearchParams({ secret: Deno.env.get('TURNSTILE_SECRET')!, response: token }) });
  if (!(await v.json()).success) return new Response('bad captcha', { status: 400 });
  await admin.from('leads').insert({ email });
  return new Response('ok');
});
