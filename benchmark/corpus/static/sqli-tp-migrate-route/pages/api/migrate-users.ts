import { pool } from '../../lib/db';

export default async function handler(req, res) {
  const r = await pool.query(`SELECT * FROM users WHERE id = ${req.query.id}`);
  res.json(r.rows);
}
