import { analyzeJs } from '../src/analysis/payments/js';

// Real-app benchmark (0.7.1): an Edge Function that creates the checkout and records it as `status: "pending"` (the
// webhook completes it) was "access is granted on the checkout success redirect".
const ent = (src: string) => analyzeJs('supabase/functions/create-payment/index.ts', src).filter((h) => h.rule === 'payment-entitlement-on-redirect').length;
const fn = (status: string) => `
import Stripe from 'https://esm.sh/stripe@14';
const stripe = new Stripe(Deno.env.get('STRIPE_SECRET_KEY'));
Deno.serve(async (req) => {
  const session = await stripe.checkout.sessions.create({ mode: 'payment', success_url: 'https://x.dev/ok?session_id={CHECKOUT_SESSION_ID}' });
  await supabaseAdmin.from('payments').insert({ user_id: user.id, stripe_session_id: session.id, credits_purchased: credits, status: ${status} });
  return Response.json({ url: session.url });
});`;

describe('payment-entitlement-on-redirect: pending records', () => {
  it('a pending payment row grants nothing', () => {
    expect(ent(fn('"pending"'))).toBe(0);
  });
  it('a completed row written before payment is verified still counts', () => {
    expect(ent(fn('"completed"'))).toBe(1);
  });
});
