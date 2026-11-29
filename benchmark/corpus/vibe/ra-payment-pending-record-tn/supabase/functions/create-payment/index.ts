import Stripe from 'https://esm.sh/stripe@14.21.0';
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.45.0';

const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY') ?? '', { apiVersion: '2023-10-16' });

Deno.serve(async (req) => {
  const supabase = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_ANON_KEY')!, {
    global: { headers: { Authorization: req.headers.get('Authorization')! } },
  });
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) return new Response('Unauthorized', { status: 401 });
  const credits = 100;
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [{ price: 'price_credits_100', quantity: 1 }],
    success_url: 'https://app.example.com/payment/success?session_id={CHECKOUT_SESSION_ID}',
    client_reference_id: user.id,
  });
  await supabase.from('payments').insert({
    user_id: user.id,
    stripe_session_id: session.id,
    credits_purchased: credits,
    status: 'pending',
  });
  return Response.json({ url: session.url });
});
