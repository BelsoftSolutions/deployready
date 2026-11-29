/** Rule metadata and the finding factory shared by the JS and Python payments analyzers. */
import type { Finding, Severity } from '../../types';
import { makeFinding } from '../../utils/finding';
import { redact } from '../../utils/redact';

export type PaymentRule =
  | 'stripe-webhook-unverified'
  | 'stripe-webhook-parsed-body'
  | 'payment-amount-from-client'
  | 'payment-entitlement-on-redirect'
  | 'stripe-redirect-url-from-request'
  | 'stripe-secret-in-client'
  | 'stripe-missing-idempotency';

interface Meta {
  cwe: string;
  owasp: string;
}

const META: Record<PaymentRule, Meta> = {
  'stripe-webhook-unverified': { cwe: 'CWE-345', owasp: 'A08:2025' },
  'stripe-webhook-parsed-body': { cwe: 'CWE-345', owasp: 'A08:2025' },
  'payment-amount-from-client': { cwe: 'CWE-602', owasp: 'A06:2025' },
  'payment-entitlement-on-redirect': { cwe: 'CWE-841', owasp: 'A06:2025' },
  'stripe-redirect-url-from-request': { cwe: 'CWE-601', owasp: 'A01:2025' },
  'stripe-secret-in-client': { cwe: 'CWE-200', owasp: 'A02:2025' },
  'stripe-missing-idempotency': { cwe: 'CWE-841', owasp: 'A06:2025' },
};

export interface RawHit {
  rule: PaymentRule;
  severity: Severity;
  title: string;
  description: string;
  recommendation: string;
  line: number;
}

export function toFinding(hit: RawHit, relPath: string, lines: string[]): Finding {
  const meta = META[hit.rule];
  const evidence = redact((lines[hit.line - 1] ?? '').trim().slice(0, 200));
  return makeFinding({
    rule: hit.rule,
    title: hit.title,
    severity: hit.severity,
    category: 'security',
    source: 'static',
    description: hit.description,
    recommendation: hit.recommendation,
    file: relPath,
    line: hit.line,
    owasp: meta.owasp,
    cwe: meta.cwe,
    evidence,
  });
}

/** Stripe event type strings (`checkout.session.completed`, `invoice.paid`, ...). */
export const STRIPE_EVENT_RE =
  /^(?:checkout\.session|invoice|invoiceitem|customer\.subscription|customer|payment_intent|payment_method|charge|setup_intent|subscription_schedule|price|product|refund|payout)\.[a-z_]+(?:\.[a-z_]+)*$/;

// ---- shared message text ---------------------------------------------------

export const UNVERIFIED = {
  title: 'Stripe webhook trusts the request body without verifying its signature',
  description:
    'This webhook handler reads the request body as a Stripe event but never calls stripe.webhooks.constructEvent (signature check). Anyone who finds the URL can POST a forged "checkout.session.completed" or "invoice.paid" event and get paid access, credits or orders for free.',
  recommendation:
    'Read the raw body (await req.text() in Next.js, express.raw({ type: "application/json" }) in Express) and call stripe.webhooks.constructEvent(rawBody, req.headers["stripe-signature"], process.env.STRIPE_WEBHOOK_SECRET) before using the event. Reject the request when it throws.',
};

export const PARSED_BODY = {
  title: 'Stripe webhook signature is checked against an already-parsed body',
  description:
    'constructEvent receives a parsed or re-serialised JSON body instead of the exact raw bytes Stripe signed. Verification will fail for every real event, and the usual "fix" is to skip the check, which lets anyone forge events.',
  recommendation:
    'Pass the untouched raw body: await req.text() (Next.js App Router), express.raw({ type: "application/json" }) on the webhook route only (Express, mounted before express.json()), or the raw payload bytes (FastAPI await request.body(), Flask request.get_data()).',
};

export const AMOUNT = {
  title: 'Payment amount or currency is taken from the client request',
  description:
    'The amount, unit_amount or currency sent to Stripe comes straight from the request body, query or form data. An attacker can change it in their browser and buy a 100 dollar product for 1 cent.',
  recommendation:
    'Never accept prices from the client. Send a product or price id, look the price up on the server (database or catalog, or a Stripe Price id you created), and compute the amount there. If you must accept a variable amount (donations), enforce a minimum and maximum on the server.',
};

export const ENTITLEMENT = {
  title: 'Access is granted on the checkout success redirect instead of a verified payment',
  description:
    'This success/return handler updates the user\'s plan or paid status without retrieving the Checkout Session from Stripe and checking payment_status. The success URL is just a link: anyone can open it (or guess a session_id) without paying.',
  recommendation:
    'Grant access from the signed webhook (checkout.session.completed / invoice.paid), or call stripe.checkout.sessions.retrieve(session_id) on the server, confirm payment_status === "paid" and that the session belongs to this user before updating anything.',
};

export const REDIRECT = {
  title: 'Stripe redirect URL is built from request headers or body',
  description:
    'success_url / cancel_url / return_url is derived from the Origin or Host header or a request field. An attacker can start a checkout with a forged origin and send victims through a Stripe page that lands on their own site (phishing), or tamper with the post-payment flow.',
  recommendation:
    'Build redirect URLs from a server-side setting (process.env.NEXT_PUBLIC_SITE_URL, a getURL() helper) or validate the origin against an allowlist before using it.',
};

export const SECRET_CLIENT = {
  title: 'Stripe secret-key client is created in code that ships to the browser',
  description:
    'new Stripe(...) is used in a client bundle file. The secret API key must never reach the browser: with it, anyone can refund, create charges, read customers and drain the account.',
  recommendation:
    'Move the Stripe server SDK into a server-only module (route handler, server action, API route) and call it from the client with fetch. Use only the publishable key (loadStripe) in browser code, and rotate any secret key that was bundled.',
};

export const IDEMPOTENCY = {
  title: 'Stripe write call has no idempotency key',
  description:
    'This payment write is not protected by an idempotency key. A retry, double-click or network timeout can create the charge, payment intent or refund twice.',
  recommendation: 'Pass { idempotencyKey: <stable per-order or per-request id> } as the second argument (Python: idempotency_key=...).',
};

/** Cheap file gate: the file mentions Stripe, a checkout session id, or a Stripe-only event name. */
export const GATE_RE = /stripe|session_id|checkout|\b(?:payment_intent|customer\.subscription)\.[a-z]|\binvoice\.(?:paid|payment_)/i;
