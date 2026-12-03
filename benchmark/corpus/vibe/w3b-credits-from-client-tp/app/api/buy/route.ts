import Stripe from 'stripe';
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
export async function POST(req: Request) {
  const { credits } = await req.json();
  const s = await stripe.checkout.sessions.create({ mode: 'payment', line_items: [{ price: 'price_fixed_pack', quantity: 1 }], metadata: { credits: String(credits) }, success_url: 'https://example.test/ok' });
  return Response.json({ url: s.url });
}
