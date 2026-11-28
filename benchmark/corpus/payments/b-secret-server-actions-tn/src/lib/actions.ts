'use server';
import Stripe from 'stripe';

export async function portal(customerId: string) {
  const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
  const s = await stripe.billingPortal.sessions.create({ customer: customerId, return_url: process.env.SITE_URL! });
  return s.url;
}
