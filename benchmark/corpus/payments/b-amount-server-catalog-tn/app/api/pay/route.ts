import Stripe from 'stripe';
import { db } from '@/lib/db';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
const CATALOG: Record<string, number> = { starter: 900, team: 2900 };

export async function POST(req: Request) {
  const { productId, quantity } = await req.json();
  const unit = CATALOG[productId];
  if (!unit) return new Response('unknown product', { status: 400 });
  const intent = await stripe.paymentIntents.create(
    { amount: unit * Number(quantity ?? 1), currency: 'usd' },
    { idempotencyKey: `pi_${productId}_${crypto.randomUUID()}` },
  );
  return Response.json({ clientSecret: intent.client_secret });
}

export async function PUT(req: Request) {
  const { productId } = await req.json();
  const product = await db.product.findUnique({ where: { id: productId } });
  const intent = await stripe.paymentIntents.create(
    { amount: product!.priceCents, currency: product!.currency },
    { idempotencyKey: `pi_${productId}` },
  );
  return Response.json({ clientSecret: intent.client_secret });
}
