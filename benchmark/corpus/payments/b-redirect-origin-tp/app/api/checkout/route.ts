import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const origin = req.headers.get('origin');
  const session = await stripe.checkout.sessions.create({
    mode: 'subscription',
    line_items: [{ price: process.env.PRICE_ID!, quantity: 1 }],
    success_url: `${origin}/success`,
    cancel_url: `${origin}/pricing`,
  });
  return Response.json({ url: session.url });
}
