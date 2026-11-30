import Stripe from 'https://esm.sh/stripe@14';
const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY'));
Deno.serve(async (req) => {
  const session = await stripe.checkout.sessions.create({ mode: 'payment', success_url: 'https://x.dev/ok?session_id={CHECKOUT_SESSION_ID}' });
  await supabaseAdmin.from('wallets').insert({ user_id: user.id, credits: 500 });
  return Response.json({ url: session.url });
});
