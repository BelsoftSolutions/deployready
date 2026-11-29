import { Pool } from 'pg';

const pool = new Pool();

export async function runSql(statement: string) {
  const result = await pool.query(statement);
  return result.rows;
}
