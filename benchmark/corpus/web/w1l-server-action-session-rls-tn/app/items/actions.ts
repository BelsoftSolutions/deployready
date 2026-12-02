'use server'
import { createClient } from '@/lib/supabase/server'

export async function toggleItem(id: string, done: boolean) {
  const supabase = await createClient()
  await supabase.from('items').update({ done }).eq('id', id)
}
