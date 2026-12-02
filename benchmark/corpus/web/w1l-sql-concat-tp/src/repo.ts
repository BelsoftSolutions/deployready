export async function load(db: any, req: any) {
  return db.query('SELECT * FROM journeys WHERE user_id = ' + req.query.user);
}
