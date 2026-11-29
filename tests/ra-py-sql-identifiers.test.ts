import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

async function scan(source: string): Promise<Array<[string, number | undefined]>> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-pysql-'));
  fs.writeFileSync(path.join(root, 'db.py'), source);
  const out = (await VulnerabilityDetector.scan(root)).filter((f) => f.rule === 'py-sql-fstring').map((f) => [f.severity, f.line] as [string, number | undefined]);
  fs.rmSync(root, { recursive: true, force: true });
  return out;
}

describe('py-sql-fstring: what fills the holes decides the severity (real-app review, 0.7.1)', () => {
  it('module constants (or a lookup in a constant dict) are not injectable', async () => {
    expect(await scan('TABLES = {"a": "ideas"}\nOPEN = "(\'open\', \'doing\')"\ndef f(kind, pid):\n    db.all_(f"SELECT body FROM {TABLES[kind]} ORDER BY rowid DESC")\n    db.one(f"SELECT COUNT(*) FROM items WHERE project_id = ? AND status IN {OPEN}", pid)\n')).toEqual([]);
  });

  it('a table name or a WHERE composed from literal fragments is a warning to check against a fixed list', async () => {
    const src = 'def g(table, id_, where, args):\n    db.one(f"SELECT * FROM {table} WHERE id = ?", id_)\n    db.all_(f"SELECT * FROM records WHERE {\' AND \'.join(where)} LIMIT ?", *args)\n';
    expect(await scan(src)).toEqual([['warning', 2], ['warning', 3]]);
  });

  it('a value in the hole stays critical', async () => {
    expect(await scan('def h(name, uid):\n    cur.execute(f"SELECT id FROM users WHERE name = \'{name}\'")\n    cur.execute(f"DELETE FROM users WHERE id = {uid} AND t = {TABLE}")\n')).toEqual([['critical', 2], ['critical', 3]]);
  });

  it('generated placeholders are not reported; a `col = ?` list from field names is a warning', async () => {
    const src = [
      'PUSHED = ("a", "b")',
      'def p(ids, after, values, item_id):',
      '    db.all_(f"SELECT * FROM records WHERE seq > ? AND tier IN ({\', \'.join(\'?\' * len(PUSHED))})", after)',
      '    db.all_(f"SELECT * FROM items WHERE id IN ({\',\'.join([\'%s\'] * len(ids))})", *ids)',
      '    conn.execute(f"UPDATE items SET {\', \'.join(f\'{f} = ?\' for f in values)}, updated_at = ? WHERE id = ?", (*values.values(), item_id))',
      '',
    ].join('\n');
    expect(await scan(src)).toEqual([['warning', 5]]);
  });
});
