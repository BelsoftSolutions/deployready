import { db } from '@/lib/db';

export async function DELETE(_req: Request, { params }: { params: { id: string } }) {
  await db.note.delete({ where: { id: params.id } });
  return new Response(null, { status: 204 });
}
