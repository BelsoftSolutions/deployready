import React from 'react';
import Stripe from 'stripe';

const stripe = new Stripe(import.meta.env.VITE_STRIPE_SECRET);

export default function Billing() {
  async function openPortal() {
    const s = await stripe.billingPortal.sessions.create({ customer: 'cus_1', return_url: window.location.href });
    window.location = s.url;
  }
  return <button onClick={openPortal}>Manage billing</button>;
}
