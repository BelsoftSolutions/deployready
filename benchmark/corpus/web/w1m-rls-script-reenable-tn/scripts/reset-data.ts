import postgres from 'postgres';
const sql = postgres(process.env.DATABASE_URL!);
async function main() {
  await sql`ALTER TABLE widgets DISABLE ROW LEVEL SECURITY`;
  await sql`TRUNCATE widgets`;
  await sql`ALTER TABLE widgets ENABLE ROW LEVEL SECURITY`;
}
main();
