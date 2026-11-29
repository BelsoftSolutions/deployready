'use server';

import { revalidatePath } from 'next/cache';
import { saveNote } from '@/lib/notes';

export async function updateNote(id: string, text: string) {
  await saveNote(id, text);
  revalidatePath('/notes');
}
