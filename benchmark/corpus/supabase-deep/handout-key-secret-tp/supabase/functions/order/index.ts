Deno.serve(async (req) => {
  const { data: { user } } = await sb.auth.getUser();
  if (!user) return new Response('no', { status: 401 });
  const keyId = Deno.env.get('RAZORPAY_KEY_SECRET');
  return new Response(JSON.stringify({ keyId }), { headers: { 'Content-Type': 'application/json' } });
});
