const express = require('express');
const app = express();

app.get('/payment/success', async (req, res) => {
  const sessionId = req.query.session_id;
  await db.orders.updateOne({ stripeSession: sessionId }, { $set: { paid: true, status: 'active' } });
  res.send('Payment received');
});
