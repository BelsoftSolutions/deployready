const express = require('express');
const app = express();
app.use(express.json());

app.post('/stripe/webhook', async (req, res) => {
  const event = req.body;
  if (event.type === 'payment_intent.succeeded') {
    await markOrderPaid(event.data.object.metadata.orderId);
  }
  res.json({ received: true });
});

app.listen(3000);
