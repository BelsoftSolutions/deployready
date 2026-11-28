import Stripe from 'stripe';

export async function getServerSideProps() {
  const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);
  const prices = await stripe.prices.list({ active: true });
  return { props: { prices: prices.data.map((p) => p.id) } };
}

export default function Billing({ prices }: { prices: string[] }) {
  return <div>{prices.join(',')}</div>;
}
