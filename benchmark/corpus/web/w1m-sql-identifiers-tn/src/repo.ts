export class Repo {
  constructor(private db: any, protected readonly tableName: string) {}
  getTable() { return this.tableName; }
  getPrimaryKey() { return 'id'; }
  async drop(id: string) {
    const sql = `DELETE FROM ${this.getTable()} WHERE ${this.getPrimaryKey()} = $1`;
    return this.db.query(sql, [id]);
  }
}
