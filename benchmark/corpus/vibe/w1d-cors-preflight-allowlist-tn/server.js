const express = require('express');
const cors = require('cors');
const app = express();
const allowed = ['https://app.example.com'];
app.use(cors({ origin: (origin, cb) => (!origin || allowed.includes(origin) ? cb(null, true) : cb(new Error('no'))), credentials: true }));
app.options('/api/chat', (req, res) => {
  res.header('Access-Control-Allow-Origin', req.headers.origin);
  res.header('Access-Control-Allow-Credentials', 'true');
  res.sendStatus(200);
});
app.listen(3000);
