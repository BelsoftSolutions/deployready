import { db } from './client';
import { getUser } from './auth';

export async function saveNote(id: string, text: string) {
  const user = await getUser();
  if (!user) throw new Error('Unauthorized');
  await db.notes.update({ id, userId: user.id }, { text });
}
