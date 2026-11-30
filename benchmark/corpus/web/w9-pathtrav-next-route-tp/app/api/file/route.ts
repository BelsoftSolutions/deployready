import { readFile } from 'fs/promises';
import path from 'path';
export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const name = searchParams.get('name') ?? '';
  const buf = await readFile(path.join(process.cwd(), 'data', name));
  return new Response(buf);
}
