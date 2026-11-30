const pool = require('../db');

async function update(id, body) {
  const fields = [];
  const params = [];
  for (const key of Object.keys(body)) {
    fields.push(`${key} = ?`);
    params.push(body[key]);
  }
  params.push(id);
  await pool.query(`UPDATE items SET ${fields.join(', ')} WHERE id = ?`, params);
}

module.exports = { update };
