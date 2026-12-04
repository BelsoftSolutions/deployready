import { db } from '@/lib/db';

export async function DELETE() {
  await db.items.deleteMany({});
  return Response.json({ ok: true });
}
