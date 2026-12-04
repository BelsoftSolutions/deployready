import pg from 'pg';
const client = new pg.Client();
const table = process.argv[2];
await client.connect();
const r = await client.query('select count(*) from ' + table);
console.log(r.rows);
