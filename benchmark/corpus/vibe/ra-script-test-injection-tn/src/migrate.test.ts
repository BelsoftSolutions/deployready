import { newDb } from "pg-mem";

test("imports a batch", async () => {
  const db = newDb().public;
  const tenant = "00000000-0000-0000-0000-000000000001";
  await db.none(`
    CREATE TABLE entities (id text, tenant_id text);
    INSERT INTO entities VALUES ('a', '${tenant}');
  `);
});
