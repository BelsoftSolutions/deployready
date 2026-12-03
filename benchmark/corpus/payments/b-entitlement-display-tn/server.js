const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const app = express();
const escapeHtml = (v) => String(v).replace(/[&<>"']/g, (c) => '&#' + c.charCodeAt(0) + ';');

app.get('/success', (req, res) => {
  res.send(`<h1>Thanks!</h1><p>Order ${escapeHtml(req.query.session_id)} is being processed.</p>`);
});

app.post('/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.STRIPE_WEBHOOK_SECRET);
  if (event.type === 'checkout.session.completed') {
    await db.users.update({ stripeCustomer: event.data.object.customer }, { plan: 'pro' });
  }
  res.sendStatus(200);
});
