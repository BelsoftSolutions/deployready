const stripe = require('stripe')(process.env.STRIPE_SECRET_KEY);

// Mounted in server.js as app.post('/api/v1/webhook/stripe', express.raw({ type: 'application/json' }), handleWebhook)
exports.handleWebhook = async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    return res.status(400).send('Webhook Error');
  }
  res.json({ received: event.type });
};
