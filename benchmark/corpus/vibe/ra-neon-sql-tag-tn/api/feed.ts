import { neon } from '@neondatabase/serverless';

const sql = neon(process.env.DATABASE_URL!);

export default async function handler(req: any, res: any) {
  const userId = req.query.userId as string;
  const cursor = req.query.cursor as string;
  const rows = await sql`
    SELECT p.id, p.caption, p.created_at
    FROM posts p
    WHERE p.user_id = ${userId}::uuid
      AND p.created_at < ${cursor}
    ORDER BY p.created_at DESC
    LIMIT 20
  `;
  await sql`UPDATE users SET last_seen = now() WHERE id = ${userId}::uuid`;
  res.json(rows);
}
