import { Pool } from 'pg';

const pool = new Pool({ connectionString: process.env.DATABASE_URL });

export default async function handler(req: any, res: any) {
  const userId = req.query.userId as string;
  const { rows } = await pool.query(`SELECT id, caption FROM posts WHERE user_id = '${userId}' ORDER BY created_at DESC`);
  res.json(rows);
}
