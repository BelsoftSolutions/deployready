'use client';
import Stripe from 'stripe';

const stripe = new Stripe(process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY as string);

export default function CheckoutButton() {
  const buy = async () => {
    const session = await stripe.checkout.sessions.create({
      mode: 'payment',
      line_items: [{ price: 'price_123', quantity: 1 }],
      success_url: location.origin + '/success',
    });
    location.href = session.url!;
  };
  return <button onClick={buy}>Buy</button>;
}
