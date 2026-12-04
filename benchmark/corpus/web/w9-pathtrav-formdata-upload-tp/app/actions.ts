'use server';
import { writeFile } from 'fs/promises';
import path from 'path';
export async function upload(formData: FormData) {
  const file = formData.get('file') as File;
  const bytes = Buffer.from(await file.arrayBuffer());
  await writeFile(path.join(process.cwd(), 'public', 'uploads', file.name), bytes);
}
