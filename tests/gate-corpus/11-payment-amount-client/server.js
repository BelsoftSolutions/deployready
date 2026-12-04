const express = require("express");
const Stripe = require("stripe");
const app = express();
app.use(express.json());
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);
app.post("/checkout", async (req, res) => {
  const session = await stripe.checkout.sessions.create({
    mode: "payment",
    line_items: [{ price_data: { currency: "usd", product_data: { name: "Order" }, unit_amount: req.body.amount }, quantity: 1 }],
    success_url: "https://shop.example/ok",
    cancel_url: "https://shop.example/cancel",
  });
  res.json({ url: session.url });
});
app.listen(3000);
