import Stripe from 'https://esm.sh/stripe@14';
const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY'));
Deno.serve(async (req) => {
  const session = await stripe.checkout.sessions.create({ mode: 'payment', success_url: 'https://x.dev/ok?session_id={CHECKOUT_SESSION_ID}' });
  await supabaseAdmin.from('security_events').insert({ user_id: user.id, event_type: 'payment_initiated' });
  return Response.json({ url: session.url });
});
