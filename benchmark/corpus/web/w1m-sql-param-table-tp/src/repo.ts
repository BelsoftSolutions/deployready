export class Repo {
  constructor(private db: any) {}
  async one(table: string, id: string) {
    return this.db.query(`SELECT * FROM ${table} WHERE id = $1`, [id]);
  }
}
