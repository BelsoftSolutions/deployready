async function listItems(db, req) {
  const sortBy = req.query.sortBy;
  return db.query(`SELECT id, name FROM items ORDER BY ${sortBy}`);
}

module.exports = { listItems };
