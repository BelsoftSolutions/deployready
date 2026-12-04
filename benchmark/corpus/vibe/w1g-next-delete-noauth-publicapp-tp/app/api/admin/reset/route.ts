import { db } from '@/db';

export async function POST() {
  await db.item.deleteMany();
  return Response.json({ ok: true });
}
