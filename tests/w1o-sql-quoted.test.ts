import { scanFiles, byRule } from './w2-helpers';

const sev = (f: Awaited<ReturnType<typeof scanFiles>>, rule: string): string[] => byRule(f, rule).map((x) => x.severity);

describe('w1o: sql-injection with quoted identifiers', () => {
  it('identifier passed through a quoting helper is not flagged', async () => {
    const f = await scanFiles({
      'src/repo.ts': 'export async function count(db: any, dialect: any, tableName: string) {\n  const r = await db.query(`SELECT COUNT(*) AS n FROM ${dialect.quoteIdentifier(tableName)}`);\n  return r;\n}\n',
    });
    expect(sev(f, 'sql-injection')).toEqual([]);
  });
  it('variables assigned from quote helpers and a numeric limit are not flagged', async () => {
    const f = await scanFiles({
      'src/sample.ts': 'export async function sample(db: any, d: any, table: string, col: string, limit: number) {\n  const t = d.formatTableName(table);\n  const c = d.quoteIdentifier(col);\n  return db.query(`SELECT ${c} FROM ${t} LIMIT ${limit}`);\n}\n',
    });
    expect(sev(f, 'sql-injection')).toEqual([]);
  });
  it('mapped quoted column list in a ternary is not flagged', async () => {
    const f = await scanFiles({
      'src/sample.ts': 'export async function sample(db: any, d: any, tbl: string, cols?: string[]) {\n  const list = cols && cols.length ? cols.map((c) => d.quoteIdentifier(c)).join(", ") : "*";\n  return db.query(`SELECT ${list} FROM ${d.qTable(tbl)}`);\n}\n',
    });
    expect(sev(f, 'sql-injection')).toEqual([]);
  });
  it('a pure returned SQL builder with a plain parameter is at most a warning', async () => {
    const f = await scanFiles({
      'src/dialect.ts': 'export class D {\n  sample(tableName: string, limit: number): string {\n    return `SELECT * FROM ${tableName} LIMIT ${limit}`;\n  }\n}\n',
    });
    expect(sev(f, 'sql-injection')).not.toContain('critical');
  });
  it('still critical: request value interpolated raw', async () => {
    const f = await scanFiles({
      'src/api.ts': 'export async function h(req: any, res: any, db: any) {\n  const r = await db.query(`SELECT * FROM users WHERE name = \'${req.query.name}\'`);\n  res.json(r);\n}\n',
    });
    expect(sev(f, 'sql-injection')).toContain('critical');
  });
  it('still critical: raw parameter next to a quoted one', async () => {
    const f = await scanFiles({
      'src/api.ts': 'export async function h(db: any, d: any, tbl: string, name: string) {\n  return db.query(`SELECT * FROM ${d.quoteIdentifier(tbl)} WHERE name = \'${name}\'`);\n}\n',
    });
    expect(sev(f, 'sql-injection')).toContain('critical');
  });
  it('still critical: a request value hidden behind a variable named like a quote helper result', async () => {
    const f = await scanFiles({
      'src/api.ts': 'export async function h(req: any, db: any) {\n  const name = req.body.name;\n  return db.query(`SELECT * FROM t WHERE n = \'${name}\'`);\n}\n',
    });
    expect(sev(f, 'sql-injection')).toContain('critical');
  });
});
