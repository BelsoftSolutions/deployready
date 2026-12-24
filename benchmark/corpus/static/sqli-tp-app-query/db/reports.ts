export async function handler(db, table) {
  return db.query(`select * from ${table}`);
}
