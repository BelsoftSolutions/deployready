export async function h(req: any, res: any, db: any) {
  const r = await db.query(`SELECT * FROM users WHERE name = '${req.query.name}'`);
  res.json(r);
}
