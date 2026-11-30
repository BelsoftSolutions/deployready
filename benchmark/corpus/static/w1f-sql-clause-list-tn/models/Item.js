const pool = require('../db');

async function update(id, updates) {
  const allowedFields = ['title', 'status', 'priority'];
  const fields = [];
  const params = [];
  for (const field of allowedFields) {
    if (updates[field] !== undefined) {
      fields.push(`${field} = ?`);
      params.push(updates[field]);
    }
  }
  if (fields.length === 0) return false;
  params.push(id);
  await pool.query(`UPDATE items SET ${fields.join(', ')} WHERE id = ?`, params);
  return true;
}

async function rename(id, name, color) {
  const sets = [];
  const values = [];
  if (name !== undefined) { sets.push('name = ?'); values.push(name); }
  if (color !== undefined) { sets.push('color = ?'); values.push(color); }
  values.push(id);
  await pool.query(`UPDATE tags SET ${sets.join(', ')} WHERE id = ?`, values);
}

async function bulk(ids, updates) {
  const allowed = ['status', 'priority'];
  const filtered = {};
  for (const key of allowed) {
    if (updates[key] !== undefined) filtered[key] = updates[key];
  }
  const setClauses = Object.keys(filtered).map((k) => `${k} = ?`).join(', ');
  await pool.query(`UPDATE items SET ${setClauses} WHERE id IN (?)`, [...Object.values(filtered), ids]);
}

module.exports = { update, rename, bulk };
