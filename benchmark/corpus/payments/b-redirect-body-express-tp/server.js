const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const app = express();
app.use(express.json());

app.post('/portal', async (req, res) => {
  const portal = await stripe.billingPortal.sessions.create({
    customer: req.user.stripeCustomerId,
    return_url: req.body.returnUrl,
  });
  res.json({ url: portal.url });
});

app.post('/checkout', async (req, res) => {
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [{ price: process.env.PRICE_ID, quantity: 1 }],
    success_url: req.headers.origin + '/success',
    cancel_url: req.headers.origin + '/cancel',
  });
  res.json({ url: session.url });
});
