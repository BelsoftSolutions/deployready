import { createClient } from '@/utils/supabase/server';

export default async function Success({ searchParams }: { searchParams: { session_id?: string } }) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (searchParams.session_id && user) {
    await supabase.from('profiles').update({ plan: 'pro', is_paid: true }).eq('id', user.id);
  }
  return <h1>Thanks for subscribing!</h1>;
}
