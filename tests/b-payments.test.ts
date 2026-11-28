import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { analyzeJs } from '../src/analysis/payments/js';
import { analyzePy } from '../src/analysis/payments/py';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

const js = (relPath: string, src: string) => analyzeJs(relPath, src.trim());
const py = (relPath: string, src: string) => analyzePy(relPath, src.trim().split('\n'));
const rules = (hits: { rule: string }[]) => hits.map((h) => h.rule);
const sev = (hits: { rule: string; severity: string }[], rule: string) => hits.filter((h) => h.rule === rule).map((h) => h.severity);

describe('stripe-webhook-unverified', () => {
  it('flags a Next.js handler that treats req.json() as the event', () => {
    const hits = js('app/api/webhooks/stripe/route.ts', `
export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === 'checkout.session.completed') await grant(event.data.object.customer);
  return new Response('ok');
}`);
    expect(sev(hits, 'stripe-webhook-unverified')).toEqual(['critical']);
  });

  it('flags an Express handler using req.body and a pages/api handler', () => {
    expect(rules(js('server.js', `
const app = require('express')();
app.post('/stripe-webhook', (req, res) => {
  const event = req.body;
  if (event.type === 'invoice.paid') pay(event);
  res.sendStatus(200);
});
// stripe`))).toContain('stripe-webhook-unverified');
    expect(rules(js('pages/api/webhook.ts', `
import Stripe from 'stripe';
export default async function handler(req, res) {
  const event = JSON.parse(req.body);
  if (event.type === 'payment_intent.succeeded') ok();
  res.json({});
}`))).toContain('stripe-webhook-unverified');
  });

  it('flags a reading of the signature header that never verifies it', () => {
    const hits = js('app/api/webhook/route.ts', `
export async function POST(req: Request) {
  const sig = req.headers.get('stripe-signature');
  const event = JSON.parse(await req.text());
  if (event.type === 'invoice.paid') await grant(event);
  return new Response('ok');
}`);
    expect(rules(hits)).toContain('stripe-webhook-unverified');
  });

  it('does not flag the official raw-body + constructEvent handler', () => {
    const hits = js('app/api/webhooks/route.ts', `
import Stripe from 'stripe';
export async function POST(req: Request) {
  const body = await req.text();
  const sig = req.headers.get('stripe-signature') as string;
  const event = stripe.webhooks.constructEvent(body, sig, process.env.STRIPE_WEBHOOK_SECRET!);
  switch (event.type) { case 'checkout.session.completed': break; }
  return new Response('ok');
}`);
    expect(rules(hits)).toEqual([]);
  });

  it('does not flag constructEventAsync, Express raw, or non-Stripe webhooks', () => {
    expect(rules(js('app/api/webhooks/route.ts', `
export async function POST(req: Request) {
  const body = await req.text();
  const event = await stripe.webhooks.constructEventAsync(body, req.headers.get('stripe-signature')!, secret);
  if (event.type === 'invoice.paid') ok();
  return new Response();
}`))).toEqual([]);
    expect(rules(js('app/api/webhooks/clerk/route.ts', `
export async function POST(req: Request) {
  const payload = await req.json();
  console.log(payload.type);
  return new Response('ok');
}`))).toEqual([]);
  });

  it('does not flag a helper module that only names Stripe events', () => {
    expect(rules(js('lib/billing/events.ts', `
export function handle(event: { type: string }) {
  switch (event.type) {
    case 'invoice.paid': return 1;
    case 'customer.subscription.deleted': return 2;
  }
}`))).toEqual([]);
  });

  it('flags FastAPI / Flask handlers and accepts construct_event', () => {
    expect(rules(py('main.py', `
import stripe
@app.post("/webhook")
async def hook(request: Request):
    event = await request.json()
    if event["type"] == "invoice.paid":
        pass`))).toContain('stripe-webhook-unverified');
    expect(rules(py('main.py', `
import stripe
@app.post("/webhook")
async def hook(request: Request):
    payload = await request.body()
    event = stripe.Webhook.construct_event(payload, request.headers["stripe-signature"], SECRET)
    if event["type"] == "invoice.paid":
        pass`))).toEqual([]);
  });
});

describe('stripe-webhook-parsed-body', () => {
  it('warns on JSON.stringify(await req.json()) and on a body variable from req.json()', () => {
    expect(sev(js('app/api/webhook/route.ts', `
export async function POST(req: Request) {
  const event = stripe.webhooks.constructEvent(JSON.stringify(await req.json()), sig, secret);
  return new Response(event.id);
}`), 'stripe-webhook-parsed-body')).toEqual(['warning']);
    expect(rules(js('app/api/webhook/route.ts', `
export async function POST(req: Request) {
  const body = await req.json();
  const event = stripe.webhooks.constructEvent(body, sig, secret);
  return new Response(event.id);
}`))).toContain('stripe-webhook-parsed-body');
  });

  it('warns on req.body unless the file applies a raw body parser', () => {
    const base = (mid: string) => `
const express = require('express');
const app = express();
${mid}
app.post('/webhook', ROUTE, (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], secret);
  res.json({ id: event.id });
});`;
    expect(rules(js('app.js', base('app.use(express.json());').replace('ROUTE, ', '')))).toContain('stripe-webhook-parsed-body');
    expect(rules(js('app.js', base('').replace('ROUTE', "express.raw({ type: 'application/json' })")))).toEqual([]);
  });

  it('accepts req.text(), buffers and Python request.body()', () => {
    expect(rules(js('app/api/webhook/route.ts', `
export async function POST(req: Request) {
  const text = await req.text();
  return Response.json(stripe.webhooks.constructEvent(text, sig, secret).id);
}`))).toEqual([]);
    expect(rules(py('app.py', `
import stripe
@app.route("/webhook", methods=["POST"])
def hook():
    event = stripe.Webhook.construct_event(request.get_data(), request.headers["Stripe-Signature"], SECRET)`))).toEqual([]);
    expect(rules(py('app.py', `
import stripe
def hook():
    payload = json.loads(request.data)
    event = stripe.Webhook.construct_event(payload, sig, SECRET)`))).toContain('stripe-webhook-parsed-body');
  });
});

describe('payment-amount-from-client', () => {
  it('flags amount, unit_amount and spread objects that come from the request', () => {
    expect(sev(js('app/api/pay/route.ts', `
export async function POST(req: Request) {
  const { amount } = await req.json();
  return Response.json(await stripe.paymentIntents.create({ amount, currency: 'usd' }, { idempotencyKey: k }));
}`), 'payment-amount-from-client')).toEqual(['critical']);
    expect(sev(js('server.js', `
app.post('/c', async (req, res) => {
  const s = await stripe.checkout.sessions.create({ line_items: [{ price_data: { currency: 'usd', unit_amount: Math.round(req.body.price * 100), product_data: { name: 'x' } }, quantity: 1 }] });
  res.json(s);
});`), 'payment-amount-from-client')).toEqual(['critical']);
    expect(sev(js('app/api/pay/route.ts', `
export async function POST(req: Request) {
  return Response.json(await stripe.paymentIntents.create({ ...(await req.json()) }));
}`), 'payment-amount-from-client')).toEqual(['critical']);
  });

  it('follows a params object and a cart map', () => {
    expect(rules(js('app/api/c/route.ts', `
export async function POST(req: Request) {
  const body = await req.json();
  const params = { mode: 'payment', line_items: [{ price_data: { currency: 'usd', unit_amount: body.cents }, quantity: 1 }] };
  return Response.json(await stripe.checkout.sessions.create(params));
}`))).toContain('payment-amount-from-client');
    expect(rules(js('app/api/c/route.ts', `
export async function POST(req: Request) {
  const { items } = await req.json();
  return Response.json(await stripe.checkout.sessions.create({ line_items: items.map((i) => ({ price_data: { unit_amount: i.price, currency: 'usd' }, quantity: i.qty })) }));
}`))).toContain('payment-amount-from-client');
  });

  it('reports currency only as a warning and a client price id only as info', () => {
    const cur = js('app/api/pay/route.ts', `
export async function POST(req: Request) {
  const { currency } = await req.json();
  return Response.json(await stripe.paymentIntents.create({ amount: 1000, currency }, { idempotencyKey: k }));
}`);
    expect(sev(cur, 'payment-amount-from-client')).toEqual(['warning']);
    const price = js('app/api/c/route.ts', `
export async function POST(req: Request) {
  const { priceId } = await req.json();
  return Response.json(await stripe.checkout.sessions.create({ mode: 'subscription', line_items: [{ price: priceId, quantity: 1 }] }));
}`);
    expect(sev(price, 'payment-amount-from-client')).toEqual(['info']);
  });

  it('demotes to warning when the value is range-checked', () => {
    expect(sev(js('app/api/pay/route.ts', `
export async function POST(req: Request) {
  const { amount } = await req.json();
  if (amount < 500 || amount > 100000) return new Response('bad', { status: 400 });
  return Response.json(await stripe.paymentIntents.create({ amount, currency: 'usd' }, { idempotencyKey: k }));
}`), 'payment-amount-from-client')).toEqual(['warning']);
  });

  it('accepts catalog lookups, DB lookups, price*quantity and env price ids', () => {
    const safe = js('app/api/pay/route.ts', `
const CATALOG = { pro: 2900 };
export async function POST(req: Request) {
  const { productId, quantity } = await req.json();
  const a = await stripe.paymentIntents.create({ amount: CATALOG[productId] * Number(quantity), currency: 'usd' }, { idempotencyKey: k });
  const product = await db.product.findUnique({ where: { id: productId } });
  const b = await stripe.paymentIntents.create({ amount: product.cents, currency: product.currency }, { idempotencyKey: k2 });
  const c = await stripe.checkout.sessions.create({ line_items: [{ price: process.env.PRICE_ID, quantity: 1 }] });
  return Response.json([a, b, c]);
}`);
    expect(rules(safe)).toEqual([]);
  });

  it('handles Python: flags request-derived amounts and ignores catalog lookups', () => {
    expect(sev(py('main.py', `
import stripe
@app.post("/pay")
def pay(body: PayIn):
    return stripe.PaymentIntent.create(amount=body.amount, currency="usd", idempotency_key="k")`), 'payment-amount-from-client')).toEqual(['critical']);
    expect(rules(py('app.py', `
import stripe
@app.route("/pay", methods=["POST"])
def pay():
    data = request.get_json()
    return stripe.PaymentIntent.create(amount=int(data["amount"] * 100), currency="usd", idempotency_key="k")`))).toContain('payment-amount-from-client');
    expect(rules(py('main.py', `
import stripe
@app.post("/pay")
def pay(body: PayIn):
    return stripe.PaymentIntent.create(amount=PRICES[body.product_id] * body.quantity, currency="usd", idempotency_key="k")`))).toEqual([]);
  });
});

describe('payment-entitlement-on-redirect', () => {
  it('warns when the success page upgrades the user without verifying', () => {
    expect(sev(js('app/checkout/success/page.tsx', `
export default async function Success({ searchParams }) {
  await supabase.from('profiles').update({ plan: 'pro' }).eq('id', user.id);
  return <p>{searchParams.session_id}</p>;
}`), 'payment-entitlement-on-redirect')).toEqual(['warning']);
  });

  it('accepts retrieve + payment_status and pure display pages', () => {
    expect(rules(js('app/checkout/success/page.tsx', `
export default async function Success({ searchParams }) {
  const s = await stripe.checkout.sessions.retrieve(searchParams.session_id);
  if (s.payment_status === 'paid') await supabase.from('profiles').update({ plan: 'pro' }).eq('id', user.id);
  return <p>ok</p>;
}`))).toEqual([]);
    expect(rules(js('app/success/page.tsx', `
export default function Success({ searchParams }) { return <p>Thanks {searchParams.session_id}</p>; }`))).toEqual([]);
  });

  it('ignores unrelated update calls on non-success paths', () => {
    expect(rules(js('app/api/profile/route.ts', `
export async function POST(req) { await db.update({ plan: 'pro' }); return new Response(); } // stripe`))).toEqual([]);
  });
});

describe('stripe-redirect-url-from-request', () => {
  it('flags origin / host / body based URLs (JS and Python)', () => {
    expect(sev(js('app/api/c/route.ts', `
export async function POST(req: Request) {
  const origin = req.headers.get('origin');
  return Response.json(await stripe.checkout.sessions.create({ success_url: \`\${origin}/ok\`, cancel_url: \`\${origin}/no\` }));
}`), 'stripe-redirect-url-from-request')).toEqual(['warning']);
    expect(rules(js('server.js', `
app.post('/p', async (req, res) => { await stripe.billingPortal.sessions.create({ customer: c, return_url: req.body.returnUrl }); });`))).toContain('stripe-redirect-url-from-request');
    expect(rules(js('server.js', `
app.post('/p', async (req, res) => { await stripe.checkout.sessions.create({ success_url: req.protocol + '://' + req.get('host') + '/ok' }); });`))).toContain('stripe-redirect-url-from-request');
    expect(rules(py('app.py', `
import stripe
def checkout():
    origin = request.headers.get("Origin")
    stripe.checkout.Session.create(success_url=f"{origin}/ok", cancel_url=request.host_url + "x")`))).toEqual(['stripe-redirect-url-from-request']);
  });

  it('accepts env urls, getURL() and allowlisted origins', () => {
    expect(rules(js('app/api/c/route.ts', `
const ALLOWED = [process.env.SITE_URL];
export async function POST(req: Request) {
  const origin = req.headers.get('origin') ?? '';
  const base = ALLOWED.includes(origin) ? origin : ALLOWED[0];
  await stripe.checkout.sessions.create({ success_url: getURL('/ok'), cancel_url: \`\${process.env.NEXT_PUBLIC_SITE_URL}/no?from=\${req.headers.get('referer')}\` });
  await stripe.checkout.sessions.create({ success_url: \`\${base}/ok\` });
  return new Response();
}`))).toEqual([]);
  });
});

describe('stripe-secret-in-client', () => {
  it('flags new Stripe in a use client file, a Vite src page, a components file and a NEXT_PUBLIC secret', () => {
    expect(sev(js('components/Buy.tsx', `'use client';
import Stripe from 'stripe';
const s = new Stripe(process.env.STRIPE_SECRET_KEY!);
export default function Buy() { return <button />; }`), 'stripe-secret-in-client')).toEqual(['critical']);
    expect(rules(js('src/pages/Billing.jsx', `
import React from 'react';
import Stripe from 'stripe';
const s = new Stripe(import.meta.env.VITE_KEY);
export default () => <div />;`))).toContain('stripe-secret-in-client');
    expect(sev(js('src/components/Pay.tsx', `
import Stripe from 'stripe';
const s = new Stripe(process.env.STRIPE_SECRET_KEY!);
export const Pay = () => null;`), 'stripe-secret-in-client')).toEqual(['warning']);
    expect(rules(js('lib/stripe.ts', `
import Stripe from 'stripe';
export const s = new Stripe(process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY!);`))).toContain('stripe-secret-in-client');
  });

  it('accepts server modules, type-only imports, getServerSideProps pages and loadStripe', () => {
    expect(rules(js('app/api/x/route.ts', `import Stripe from 'stripe'; const s = new Stripe(process.env.STRIPE_SECRET_KEY!);`))).toEqual([]);
    expect(rules(js('utils/stripe/config.ts', `import Stripe from 'stripe'; export const stripe = new Stripe(process.env.STRIPE_SECRET_KEY ?? '');`))).toEqual([]);
    expect(rules(js('components/P.tsx', `'use client';
import type Stripe from 'stripe';
export default function P({ p }: { p: Stripe.Price }) { return <b>{p.id}</b>; }`))).toEqual([]);
    expect(rules(js('pages/billing.tsx', `
import Stripe from 'stripe';
export async function getServerSideProps() { const s = new Stripe(process.env.STRIPE_SECRET_KEY!); return { props: {} }; }
export default function B() { return <div />; }`))).toEqual([]);
    expect(rules(js('components/S.tsx', `'use server';
import Stripe from 'stripe';
const s = new Stripe(process.env.STRIPE_SECRET_KEY!);`))).toEqual([]);
  });
});

describe('stripe-missing-idempotency', () => {
  it('reports info for route handlers without a key and accepts keys', () => {
    expect(sev(js('app/api/pay/route.ts', `
export async function POST(req: Request) {
  return Response.json(await stripe.refunds.create({ payment_intent: 'pi_1' }));
}`), 'stripe-missing-idempotency')).toEqual(['info']);
    expect(rules(js('app/api/pay/route.ts', `
export async function POST(req: Request) {
  return Response.json(await stripe.refunds.create({ payment_intent: 'pi_1' }, { idempotencyKey: 'r1' }));
}`))).toEqual([]);
    expect(rules(js('lib/refund.ts', `export const refund = () => stripe.refunds.create({ payment_intent: 'pi_1' });`))).toEqual([]);
    expect(rules(py('main.py', `
import stripe
@app.post("/r")
def r():
    return stripe.Refund.create(payment_intent="pi_1")`))).toEqual(['stripe-missing-idempotency']);
  });
});

describe('robustness and integration', () => {
  it('returns no hits on unparsable or unrelated files', () => {
    expect(analyzeJs('a.ts', 'stripe ((( {{{ ===')).toEqual([]);
    expect(analyzeJs('a.ts', 'export const x = 1;')).toEqual([]);
    expect(analyzePy('a.py', ['def broken(:', 'stripe'])).toEqual([]);
  });

  it('runs through VulnerabilityDetector.scan with CWE, OWASP and evidence', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-pay-'));
    try {
      fs.mkdirSync(path.join(dir, 'app/api/webhooks'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'app/api/webhooks/route.ts'), `
export async function POST(req: Request) {
  const event = await req.json();
  if (event.type === 'invoice.paid') await grant(event);
  return new Response('ok');
}
`);
      const findings = await VulnerabilityDetector.scan(dir);
      const f = findings.find((x) => x.rule === 'stripe-webhook-unverified');
      expect(f).toMatchObject({ severity: 'critical', cwe: 'CWE-345', owasp: 'A08:2025', file: 'app/api/webhooks/route.ts', line: 3, source: 'static', category: 'security' });
      expect(f?.evidence).toContain('req.json()');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
