Deno.serve(async (req) => {
  const { to, subject, html } = await req.json();
  const r = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: `Bearer ${Deno.env.get('RESEND_API_KEY')}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: 'hello@example.com', to, subject, html }),
  });
  return new Response(await r.text());
});
