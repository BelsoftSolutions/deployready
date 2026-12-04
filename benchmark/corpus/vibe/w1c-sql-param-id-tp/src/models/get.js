const ALLOWED_DIRS = ['asc', 'desc'];

async function getItem(db, req) {
  const dir = ALLOWED_DIRS.includes(req.query.dir) ? req.query.dir : 'asc';
  const id = req.params.id;
  return db.query(`SELECT * FROM items WHERE id = ${id} ORDER BY name ${dir}`);
}

module.exports = { getItem };
