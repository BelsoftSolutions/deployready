import { db } from './client';

export async function saveNote(userId: string, id: string, text: string) {
  await db.notes.update({ id, userId }, { text });
}
