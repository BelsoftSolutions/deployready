import { Pool } from 'pg';

const pool = new Pool();

export async function runReadOnly(statement: string) {
  if (!/^\s*select\s/i.test(statement) || /;|--/.test(statement)) {
    throw new Error('only single read-only SELECT statements are allowed');
  }
  const result = await pool.query(statement);
  return result.rows;
}
