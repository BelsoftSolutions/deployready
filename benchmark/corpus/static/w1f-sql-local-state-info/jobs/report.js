const db = require('../db');

async function dailyCount() {
  const since = Date.now() - 86400000;
  const rows = await db.query(`SELECT COUNT(*) AS n FROM events WHERE created_at > ${since}`);
  return rows[0].n;
}

module.exports = { dailyCount };
