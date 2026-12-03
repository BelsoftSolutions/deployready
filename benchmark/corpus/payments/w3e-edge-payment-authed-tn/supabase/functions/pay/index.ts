import Stripe from 'npm:stripe@14';
Deno.serve(async (req) => {
  const { data: { user } } = await sb.auth.getUser();
  if (!user) return new Response('no', { status: 401 });
  const { amount } = await req.json();
  const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY')!);
  const s = await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price_data: { currency: 'usd', product_data: { name: 'Order' }, unit_amount: amount }, quantity: 1 }], success_url: 'https://shop.example/ok' });
  return new Response(JSON.stringify({ url: s.url }));
});
