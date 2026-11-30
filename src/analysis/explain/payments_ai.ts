import type { RuleTemplate } from './types';

export const PAYMENT_AI_RULES: Record<string, RuleTemplate> = {
  'stripe-webhook-unverified': {
    what: 'Your Stripe webhook does not check Stripe\'s signature, so anyone can post a fake "payment succeeded" event and get paid features for free.',
    fix: {
      generic: 'Verify the signature on the raw request body before trusting the event, and store the webhook secret in an environment variable.',
      next: [
        'Read the raw body and verify it:',
        '```ts',
        'const body = await req.text();',
        'const event = stripe.webhooks.constructEvent(body, req.headers.get(\'stripe-signature\')!, process.env.STRIPE_WEBHOOK_SECRET!);',
        '```',
      ].join('\n'),
      express: [
        'Use the raw body parser on this route only, then verify:',
        '```ts',
        'app.post(\'/webhook\', express.raw({ type: \'application/json\' }), (req, res) => {',
        '  const event = stripe.webhooks.constructEvent(req.body, req.headers[\'stripe-signature\'], process.env.STRIPE_WEBHOOK_SECRET);',
        '});',
        '```',
      ].join('\n'),
      fastapi: [
        'Verify the raw payload:',
        '```python',
        'payload = await request.body()',
        'event = stripe.Webhook.construct_event(payload, request.headers["stripe-signature"], os.environ["STRIPE_WEBHOOK_SECRET"])',
        '```',
      ].join('\n'),
      flask: [
        'Verify the raw payload:',
        '```python',
        'event = stripe.Webhook.construct_event(request.get_data(), request.headers["Stripe-Signature"], os.environ["STRIPE_WEBHOOK_SECRET"])',
        '```',
      ].join('\n'),
    },
  },
  'stripe-webhook-parsed-body': {
    what: 'The webhook signature is checked against a re-parsed body, which breaks verification or tempts you to skip it, so forged events may get through.',
    fix: {
      generic: 'Pass the raw, unparsed request body to `stripe.webhooks.constructEvent`, never `JSON.stringify(req.body)`.',
      next: 'Use `const body = await req.text();` and pass `body` to `stripe.webhooks.constructEvent(body, signature, secret)`.',
      express: 'Register `express.raw({ type: \'application/json\' })` for the webhook route before `express.json()` and pass `req.body` (a Buffer) to `constructEvent`.',
      fastapi: 'Use `payload = await request.body()` and pass that to `stripe.Webhook.construct_event`.',
      flask: 'Use `request.get_data()` and pass that to `stripe.Webhook.construct_event`.',
    },
  },
  'stripe-secret-in-client': {
    what: 'Your Stripe secret key is in code that ships to the browser, so anyone can use it to refund payments, read customers and move money.',
    fix: {
      generic: 'Roll the key in the Stripe dashboard now. Use only the publishable key (`pk_`) in the browser and create payments from server code with the secret key in a server-only environment variable.',
      vite: 'Roll the key. Remove any `VITE_` secret; create Checkout sessions in an edge function or API route and use only the publishable key in the app.',
      next: 'Roll the key. Remove the `NEXT_PUBLIC_` prefix, read it only in route handlers or server actions, and keep the browser on the publishable key.',
    },
  },
  'payment-amount-from-client': {
    what: 'The price or amount is taken from the request, so a customer can change it to 1 cent and buy anything for almost nothing.',
    fix: {
      generic: 'Look the price up on the server from your own product table or a Stripe price id on an allowlist, and never trust an amount sent by the browser.',
      next: [
        'Map a product id to a price on the server:',
        '```ts',
        'const price = PRICES[body.productId];',
        'if (!price) return NextResponse.json({ error: \'bad product\' }, { status: 400 });',
        '```',
      ].join('\n'),
    },
  },
  'payment-entitlement-on-redirect': {
    what: 'Access is granted when the user lands on the success page, so anyone can open that URL directly and get the paid feature without paying.',
    fix: { generic: 'Grant access only from the verified Stripe webhook (`checkout.session.completed`), and have the success page read the entitlement from your database.' },
  },
  'stripe-redirect-url-from-request': {
    what: 'The checkout success or cancel URL comes from the request, so an attacker can send customers to a lookalike site after paying.',
    fix: { generic: 'Build the success and cancel URLs on the server from a fixed base (an `APP_URL` environment variable plus the path), never from request data.' },
  },
  'stripe-missing-idempotency': {
    what: 'Stripe calls are made without an idempotency key, so a retry or double click can charge a customer twice.',
    fix: {
      generic: 'Pass an idempotency key that is stable for the action: `stripe.paymentIntents.create(params, { idempotencyKey: orderId })`.',
      python: 'Pass a stable key: `stripe.PaymentIntent.create(**params, idempotency_key=order_id)`.',
    },
  },
  'llm-key-in-client': {
    what: 'An AI provider key is in code that runs in the browser, so anyone can copy it and run up your bill or abuse your account.',
    fix: {
      generic: 'Rotate the key at the provider. Call the model from a server route or edge function that reads the key from a server-only environment variable and checks the user and rate limit.',
      vite: 'Rotate the key. Remove the `VITE_` variable and call the model from an edge function or API route instead.',
      next: 'Rotate the key. Remove `NEXT_PUBLIC_`, call the model only from a route handler or server action.',
    },
  },
  'llm-route-no-auth-or-limit': {
    what: 'An endpoint that calls a paid AI model has no login or rate limit, so anyone can use it in a loop and run up your bill.',
    fix: {
      generic: 'Require a signed-in user and add a per-user rate limit and a daily spending cap before calling the model.',
      next: [
        'Check the user, then the limit, before calling the model:',
        '```ts',
        'const session = await auth();',
        'if (!session?.user) return new Response(\'Unauthorized\', { status: 401 });',
        'const { success } = await ratelimit.limit(session.user.id);',
        'if (!success) return new Response(\'Too many requests\', { status: 429 });',
        '```',
      ].join('\n'),
    },
  },
  'llm-no-max-tokens': {
    what: 'The model call has no output limit, so one request can generate a huge response and a surprisingly large bill.',
    fix: { generic: 'Set a limit on every call, for example `max_tokens: 1024` (or `maxOutputTokens`), and cap the input size too.' },
  },
  'llm-output-to-sink': {
    what: 'Model output is passed straight to a dangerous function (shell, SQL, HTML or eval), so a prompt injection can turn into code execution or data theft.',
    fix: { generic: 'Treat model output as untrusted input: validate it against a schema (for example zod), allowlist the actions it can trigger, and never pass it to a shell, SQL string or `innerHTML`.' },
  },
  'prompt-injection-system-prompt': {
    what: 'User text is placed inside the system prompt, so an attacker can rewrite the model\'s rules and make it leak data or misbehave.',
    fix: { generic: 'Keep the system prompt fixed. Send user text only as a `user` message, and treat anything the model returns as untrusted.' },
  },
  'agent-tool-dangerous-capability': {
    what: 'An AI agent can use a powerful tool (shell, file write or raw SQL) with no checks, so a prompt injection can make it damage or leak your data.',
    fix: { generic: 'Give the agent the smallest tool set you can, allowlist arguments, run it with a read-only or sandboxed account, and ask a human to approve destructive steps.' },
  },
  'rag-no-tenant-filter': {
    what: 'The document search does not filter by user or tenant, so one customer\'s question can retrieve and reveal another customer\'s documents.',
    fix: { generic: 'Store the owner or tenant id with each chunk and always filter on it in the vector query, for example `filter: { tenant_id: user.tenantId }`.' },
  },
};
