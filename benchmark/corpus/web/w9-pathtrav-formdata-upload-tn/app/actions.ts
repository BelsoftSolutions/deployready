'use server';
import { writeFile } from 'fs/promises';
import path from 'path';
import { randomUUID } from 'crypto';
export async function upload(formData: FormData) {
  const file = formData.get('file') as File;
  const bytes = Buffer.from(await file.arrayBuffer());
  const stored = `${randomUUID()}.bin`;
  await writeFile(path.join(process.cwd(), 'public', 'uploads', stored), bytes);
}
