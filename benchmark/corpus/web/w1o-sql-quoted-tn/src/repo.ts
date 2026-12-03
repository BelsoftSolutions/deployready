export async function count(db: any, dialect: any, tableName: string, limit: number) {
  const t = dialect.quoteIdentifier(tableName);
  return db.query(`SELECT COUNT(*) AS n FROM ${t} LIMIT ${limit}`);
}
