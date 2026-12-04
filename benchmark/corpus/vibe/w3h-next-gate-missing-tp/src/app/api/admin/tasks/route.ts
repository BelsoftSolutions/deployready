import { db } from '@/lib/db';
export async function POST(req: Request) {
  const b = await req.json();
  await db.task.create({ data: { title: String(b.title) } });
  return Response.json({ ok: true });
}
