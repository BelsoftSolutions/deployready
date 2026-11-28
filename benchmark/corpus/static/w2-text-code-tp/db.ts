import jwt from 'jsonwebtoken';
export async function find(db, id) {
  return db.query(`SELECT * FROM users WHERE id = ${id}`);
}
export const token = (payload) => jwt.sign(payload, 'a-hardcoded-signing-key');
