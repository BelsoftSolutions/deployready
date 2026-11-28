'use client';
import type Stripe from 'stripe';
import { getStripe } from '@/utils/stripe/client';

export default function Pricing({ prices }: { prices: Stripe.Price[] }) {
  return <ul>{prices.map((p) => <li key={p.id} onClick={() => getStripe()}>{p.unit_amount}</li>)}</ul>;
}
