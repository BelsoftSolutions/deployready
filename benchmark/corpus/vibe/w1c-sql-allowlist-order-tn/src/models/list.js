const ALLOWED_SORT = ['name', 'created_at', 'price'];

async function listItems(db, req) {
  const sortBy = req.query.sortBy;
  if (!ALLOWED_SORT.includes(sortBy)) {
    throw new Error('invalid sort column');
  }
  return db.query(`SELECT id, name FROM items ORDER BY ${sortBy}`);
}

module.exports = { listItems };
