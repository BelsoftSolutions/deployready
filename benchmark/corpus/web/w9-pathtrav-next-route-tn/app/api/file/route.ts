import { readFile } from 'fs/promises';
import path from 'path';
const ALLOWED = ['terms.txt', 'privacy.txt'];
export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const name = searchParams.get('name') ?? '';
  if (!ALLOWED.includes(name)) return new Response('not found', { status: 404 });
  const buf = await readFile(path.join(process.cwd(), 'data', name));
  return new Response(buf);
}
