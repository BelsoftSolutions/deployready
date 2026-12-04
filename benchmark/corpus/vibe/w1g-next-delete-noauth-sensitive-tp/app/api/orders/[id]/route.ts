import { db } from '@/db';

export async function DELETE(_req: Request, { params }: { params: { id: string } }) {
  await db.order.delete({ where: { id: params.id } });
  return Response.json({ ok: true });
}
