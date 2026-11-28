export default function Page() {
  return (
    <main>
      <p>Never run ALTER TABLE users DISABLE ROW LEVEL SECURITY on a table that holds user data.</p>
      <p>The service_role key bypasses Row Level Security, so keep it on the server.</p>
      <pre>{"db.query(`SELECT * FROM users WHERE id = ${id}`)"}</pre>
    </main>
  );
}
