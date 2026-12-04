import { db } from '@/db';

export async function DELETE(req: Request) {
  const { id } = await req.json();
  await db.item.delete({ where: { id } });
  return Response.json({ ok: true });
}
