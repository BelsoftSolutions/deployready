import Stripe from 'stripe';
import { createClient } from '@/utils/supabase/server';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export default async function Success({ searchParams }: { searchParams: { session_id?: string } }) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!searchParams.session_id || !user) return <p>Missing session</p>;
  const session = await stripe.checkout.sessions.retrieve(searchParams.session_id);
  if (session.payment_status === 'paid' && session.client_reference_id === user.id) {
    await supabase.from('profiles').update({ plan: 'pro' }).eq('id', user.id);
  }
  return <h1>Thanks!</h1>;
}
