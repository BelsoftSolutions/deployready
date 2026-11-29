const express = require('express');
const app = express();
const notes = [
  { id: 1, owner: 1, text: 'alice private note' },
  { id: 2, owner: 2, text: 'bob private note' },
];

function requireAuth(req, res, next) {
  if (!req.headers.authorization) return res.status(401).end();
  req.user = { id: 1 };
  next();
}

app.get('/api/notes', requireAuth, (req, res) => res.json(notes));
app.listen(3000);
