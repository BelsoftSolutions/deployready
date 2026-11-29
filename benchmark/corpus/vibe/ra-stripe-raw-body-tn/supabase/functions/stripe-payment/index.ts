import Stripe from 'https://esm.sh/stripe@14.21.0';

const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY') ?? '', { apiVersion: '2023-10-16' });
const WEBHOOK_SECRET = Deno.env.get('STRIPE_WEBHOOK_SECRET') ?? '';

async function createCheckout(req: Request): Promise<Response> {
  const body = await req.json();
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [{ price: 'price_basic', quantity: 1 }],
    success_url: 'https://example.com/ok',
    client_reference_id: String(body.userId ?? ''),
  });
  return Response.json({ url: session.url });
}

async function webhook(req: Request): Promise<Response> {
  const signature = req.headers.get('stripe-signature');
  if (!signature) return new Response('No signature', { status: 400 });
  const body = await req.text();
  const event = await stripe.webhooks.constructEventAsync(body, signature, WEBHOOK_SECRET);
  return Response.json({ received: event.type });
}

Deno.serve((req) => (new URL(req.url).pathname.endsWith('/webhook') ? webhook(req) : createCheckout(req)));
