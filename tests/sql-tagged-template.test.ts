import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

// Real-app benchmark (0.7.1): 328 false critical sql-injection findings in one AI-built app came from
// postgres.js / Neon tagged templates (sql`... ${id}`), which bind values as parameters.
async function sqlHits(code: string): Promise<number[]> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-sqltag-'));
  fs.mkdirSync(path.join(dir, 'api'));
  fs.writeFileSync(path.join(dir, 'api', 'admin.ts'), code);
  const f = await VulnerabilityDetector.scan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  return f.filter((x) => x.rule === 'sql-injection').map((x) => x.line!);
}

describe('sql-injection and tagged templates', () => {
  it('stays silent on sql`` / Prisma.sql / $queryRaw tagged templates', async () => {
    const code = [
      "import { neon } from '@neondatabase/serverless';",
      'const sql = neon(process.env.DATABASE_URL!);',
      'export async function get(req: any) {',
      '  const id = req.query.id;',
      '  const rows = await sql`SELECT * FROM users WHERE id = ${id} LIMIT 1`;',
      '  const more = await sql`',
      '    SELECT device_fingerprint FROM users WHERE id = ${id}::uuid',
      '  `;',
      '  const p = await prisma.$queryRaw`SELECT * FROM posts WHERE author = ${id}`;',
      '  const q = Prisma.sql`DELETE FROM sessions WHERE user_id = ${id}`;',
      '  return [rows, more, p, q];',
      '}',
    ].join('\n');
    expect(await sqlHits(code)).toEqual([]);
  });
  it('still fires on a plain template, String.raw, and concatenation', async () => {
    const code = [
      'export async function get(req: any, db: any) {',
      '  const id = req.query.id;',
      '  await db.query(`SELECT * FROM users WHERE id = ${id}`);',
      '  await db.query(String.raw`SELECT * FROM users WHERE id = ${id}`);',
      "  await db.query('SELECT * FROM users WHERE id = ' + id);",
      '}',
    ].join('\n');
    expect(await sqlHits(code)).toEqual([3, 4, 5]);
  });
});
