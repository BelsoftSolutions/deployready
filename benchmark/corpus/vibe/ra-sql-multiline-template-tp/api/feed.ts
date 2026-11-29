import { Pool } from 'pg';

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

export default async function handler(req: any, res: any) {
  const userId = req.query.userId as string;
  const { rows } = await pool.query(`
    SELECT p.id, p.caption FROM posts p
    WHERE p.user_id = '${userId}'
    ORDER BY p.created_at DESC LIMIT 20
  `);
  res.json(rows);
}
