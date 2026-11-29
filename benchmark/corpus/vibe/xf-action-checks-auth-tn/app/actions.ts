'use server';

import { auth } from '@/lib/auth';
import { saveNote } from '@/lib/notes';

export async function updateNote(id: string, text: string) {
  const session = await auth();
  if (!session) throw new Error('Unauthorized');
  await saveNote(session.user.id, id, text);
}
