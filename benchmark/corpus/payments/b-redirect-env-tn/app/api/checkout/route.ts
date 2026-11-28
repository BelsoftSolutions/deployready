import Stripe from 'stripe';
import { getURL } from '@/utils/helpers';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
const ALLOWED = [process.env.NEXT_PUBLIC_SITE_URL!, 'https://app.example.com'];

export async function POST(req: Request) {
  const session = await stripe.checkout.sessions.create({
    mode: 'subscription',
    line_items: [{ price: process.env.PRICE_ID!, quantity: 1 }],
    success_url: getURL('/account'),
    cancel_url: getURL(),
  });
  return Response.json({ url: session.url });
}

export async function PUT(req: Request) {
  const origin = req.headers.get('origin') ?? '';
  const base = ALLOWED.includes(origin) ? origin : ALLOWED[0];
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [{ price: process.env.PRICE_ID!, quantity: 1 }],
    success_url: `${base}/success`,
    cancel_url: `${process.env.NEXT_PUBLIC_SITE_URL}/cancel?from=${req.headers.get('referer')}`,
  });
  return Response.json({ url: session.url });
}
