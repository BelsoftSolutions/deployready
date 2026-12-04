const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();
const BASE = path.resolve(__dirname, 'uploads');
app.get('/download', (req, res) => {
  const target = path.resolve(BASE, path.basename(String(req.query.name)));
  if (!target.startsWith(BASE + path.sep)) return res.status(400).end();
  fs.readFile(target, (err, data) => res.send(data));
});
app.listen(3000);
