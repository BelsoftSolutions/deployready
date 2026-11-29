'use server';

import { createClient } from '@/utils/supabase/server';

export async function renameProject(id: string, name: string) {
  const supabase = createClient();
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Unauthorized');
  await supabase.from('projects').update({ name }).eq('id', id).eq('owner_id', user.id);
}

export async function joinWaitlist(formData: FormData) {
  const supabase = createClient();
  await supabase.from('waitlist').insert({ email: String(formData.get('email')) });
}
