import { Client } from 'pg';
export async function seedRow(c: Client, id: string) {
  return c.query(`select * from items where id = '${id}'`);
}
