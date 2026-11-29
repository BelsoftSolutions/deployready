const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const app = express();

app.get('/success', (req, res) => {
  res.send(`<h1>Thanks!</h1><p>Order ${req.query.session_id} is being processed.</p>`);
});

app.post('/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.STRIPE_WEBHOOK_SECRET);
  if (event.type === 'checkout.session.completed') {
    await db.users.update({ stripeCustomer: event.data.object.customer }, { plan: 'pro' });
  }
  res.sendStatus(200);
});
