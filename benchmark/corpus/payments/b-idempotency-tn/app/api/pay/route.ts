import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST(req: Request) {
  const { orderId } = await req.json();
  const order = await getOrder(orderId);
  const intent = await stripe.paymentIntents.create(
    { amount: order.totalCents, currency: order.currency },
    { idempotencyKey: `order_${orderId}` },
  );
  const refund = await stripe.refunds.create({ payment_intent: order.pi }, { idempotencyKey: `refund_${orderId}` });
  return Response.json({ clientSecret: intent.client_secret, refund: refund.id });
}
