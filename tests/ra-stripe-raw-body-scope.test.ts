import { analyzeJs } from '../src/analysis/payments/js';

// Real-app benchmark (0.7.1): `const body = await req.text()` in the webhook was confused with `const body = await
// req.json()` in another handler of the same file; controllers whose route is mounted with express.raw() in server.js
// were a warning although this file cannot see the mount.
const parsed = (src: string, file = 'supabase/functions/stripe-payment/index.ts') =>
  analyzeJs(file, src).filter((h) => h.rule === 'stripe-webhook-parsed-body').map((h) => h.severity);

describe('stripe-webhook-parsed-body: scope and mount', () => {
  it('uses the declaration in the handler that calls constructEvent', () => {
    const src = [
      "import Stripe from 'stripe';",
      'const stripe = new Stripe(Deno.env.get("STRIPE_KEY"));',
      'async function createCheckout(req) { const body = await req.json(); return stripe.checkout.sessions.create({ line_items: body.items }); }',
      'async function webhook(req) {',
      "  const signature = req.headers.get('stripe-signature');",
      '  const body = await req.text();',
      '  const event = await stripe.webhooks.constructEventAsync(body, signature, SECRET);',
      '  return event;',
      '}',
    ].join('\n');
    expect(parsed(src)).toEqual([]);
    expect(parsed(src.replace('const body = await req.text();', 'const body = await req.json();'))).toEqual(['warning']);
  });
  it('uses the block-scoped declaration when one handler branches on the path', () => {
    const src = [
      "import Stripe from 'stripe';",
      'const stripe = new Stripe(Deno.env.get("STRIPE_KEY"));',
      'Deno.serve(async (req) => {',
      "  if (req.url.endsWith('/checkout')) { const body = await req.json(); return Response.json(body); }",
      "  if (req.url.endsWith('/webhook')) {",
      "    const signature = req.headers.get('stripe-signature');",
      '    try {',
      '      const body = await req.text();',
      '      const event = await stripe.webhooks.constructEventAsync(body, signature, SECRET);',
      '      return Response.json(event);',
      '    } catch { return new Response(null, { status: 400 }); }',
      '  }',
      '});',
    ].join('\n');
    expect(parsed(src)).toEqual([]);
  });
  it('req.body in a controller with no visible body parser is info; with express.json() or Firebase onRequest it is a warning', () => {
    const ctl = [
      "const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);",
      'exports.handleWebhook = async (req, res) => {',
      "  const sig = req.headers['stripe-signature'];",
      '  const event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);',
      '  res.json({ received: event.id });',
      '};',
    ].join('\n');
    expect(parsed(ctl, 'backend/controllers/billingController.js')).toEqual(['info']);
    expect(parsed(`const express = require('express'); const app = express(); app.use(express.json());\n${ctl}`, 'backend/server.js')).toEqual(['warning']);
    expect(parsed(`const { onRequest } = require('firebase-functions/v2/https');\nexports.w = onRequest(async (req, res) => {\n${ctl.split('\n').slice(2, 4).join('\n')}\n});\nconst stripe = require('stripe')(process.env.K);`, 'functions/src/processStripeWebhook.ts')).toEqual(['warning']);
  });
});
