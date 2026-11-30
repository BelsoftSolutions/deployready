// Edge function that sends a transactional email through a mail provider.
const MAIL_API_KEY = 'k9Xq2LmPv8Zt4Rw7Bn3Yc6Hd1Js5Fg0A';

Deno.serve(async (req: Request) => {
  const { to, subject } = await req.json();
  const res = await fetch('https://mail.provider.invalid/v1/send', {
    method: 'POST',
    headers: { Authorization: `Bearer ${MAIL_API_KEY}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ to, subject }),
  });
  return new Response(await res.text(), { status: res.status });
});
