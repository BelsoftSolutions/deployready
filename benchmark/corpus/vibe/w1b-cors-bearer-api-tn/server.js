const express = require('express');
const cors = require('cors');
const app = express();
app.use(cors({ origin: '*' }));
app.get('/api/v1/items', (req, res) => {
  if (!(req.headers.authorization || '').startsWith('Bearer ')) return res.status(401).end();
  res.json([]);
});
app.listen(3000);
