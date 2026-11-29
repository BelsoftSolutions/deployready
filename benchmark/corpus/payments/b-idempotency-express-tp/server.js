const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const app = express();
app.use(express.json());

const PRICES = { pro: 2900 };

app.post('/pay', async (req, res) => {
  const intent = await stripe.paymentIntents.create({ amount: PRICES[req.body.plan], currency: 'usd' });
  res.json({ clientSecret: intent.client_secret });
});

app.post('/refund', async (req, res) => {
  const refund = await stripe.refunds.create({ payment_intent: req.body.paymentIntentId });
  res.json(refund);
});
