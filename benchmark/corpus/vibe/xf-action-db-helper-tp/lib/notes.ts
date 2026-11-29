import { db } from './client';

export async function saveNote(id: string, text: string) {
  await db.notes.update({ id }, { text });
}
