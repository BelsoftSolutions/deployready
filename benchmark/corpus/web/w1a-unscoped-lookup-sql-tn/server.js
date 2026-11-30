const express = require('express');
const db = require('./db');
const requireAuth = require('./auth');
const app = express();

app.get('/api/statuses', requireAuth, async (req, res) => {
  res.json(await db.query('SELECT * FROM statuses'));
});

app.listen(3000);
