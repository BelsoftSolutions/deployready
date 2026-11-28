const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);
const app = express();
app.use(express.json());

app.post('/create-checkout-session', async (req, res) => {
  const session = await stripe.checkout.sessions.create({
    mode: 'payment',
    line_items: [
      {
        price_data: {
          currency: 'usd',
          product_data: { name: req.body.name },
          unit_amount: req.body.price * 100,
        },
        quantity: 1,
      },
    ],
    success_url: process.env.SITE_URL + '/success',
    cancel_url: process.env.SITE_URL + '/cancel',
  });
  res.json({ url: session.url });
});
