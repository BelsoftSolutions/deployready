const SORT_COLUMNS = { name: 'c.name', price: 'c.price' };

async function search(request, req) {
  let filterQuery = 'WHERE 1=1';
  if (req.query.category) filterQuery += ' AND c.category_id = @category_id';
  if (req.query.level) filterQuery += ' AND c.level = @level';
  const sortColumn = SORT_COLUMNS[req.query.sortBy] || 'c.created_at';
  const order = req.query.order === 'desc' ? 'DESC' : 'ASC';
  const query = `
    SELECT c.* FROM courses c ${filterQuery}
    ORDER BY ${sortColumn} ${order};
  `;
  return request.query(query);
}

module.exports = { search };
