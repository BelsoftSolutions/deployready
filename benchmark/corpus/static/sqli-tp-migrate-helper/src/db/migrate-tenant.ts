export async function migrateTenant(db, schema) {
  return db.query(`SELECT * FROM ${schema}.settings`);
}
