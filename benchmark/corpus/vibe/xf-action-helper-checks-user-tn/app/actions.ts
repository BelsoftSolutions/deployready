'use server';

import { saveNote } from '../lib/notes';

export async function updateNote(id: string, text: string) {
  await saveNote(id, text);
}
