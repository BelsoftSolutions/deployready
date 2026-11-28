export const posts = [
  {
    slug: 'sql-injection',
    body: `
Never build SQL like this:

  const rows = await db.query("SELECT * FROM users WHERE id = " + id)
  db.query(\`SELECT * FROM users WHERE email = '\${email}'\`)

Sign tokens with an environment variable, not a literal:

  jwt.sign(payload, "do-not-do-this-secret")
  const password = "example-password-value"
`,
  },
];
