import { resolveAdminContext } from '@/lib/admin-gate';
import { db } from '@/lib/db';
export async function POST(req: Request) {
  await resolveAdminContext(req);
  const b = await req.json();
  await db.task.create({ data: { title: String(b.title) } });
  return Response.json({ ok: true });
}
