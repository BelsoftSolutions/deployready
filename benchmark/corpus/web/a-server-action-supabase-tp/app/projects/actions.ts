'use server';

import { createClient } from '@/utils/supabase/server';

export async function renameProject(id: string, name: string) {
  const supabase = createClient();
  await supabase.from('projects').update({ name }).eq('id', id);
}
