import { db } from './client';

async function main(table: string) {
  await db.query(`select * from ${table}`);
}

if (require.main === module) {
  main(process.argv[2]!);
}
