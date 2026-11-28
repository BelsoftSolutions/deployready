const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const app = express();
app.use(express.json());

const PRICES = { monthly: process.env.PRICE_MONTHLY, yearly: process.env.PRICE_YEARLY };

app.post('/create-checkout-session', async (req, res) => {
  const priceId = PRICES[req.body.plan];
  if (!priceId) return res.status(400).json({ error: 'unknown plan' });
  const session = await stripe.checkout.sessions.create({
    mode: 'subscription',
    line_items: [{ price: priceId, quantity: 1 }],
    success_url: `${process.env.SITE_URL}/success?session_id={CHECKOUT_SESSION_ID}`,
    cancel_url: `${process.env.SITE_URL}/pricing`,
  });
  res.json({ url: session.url });
});
