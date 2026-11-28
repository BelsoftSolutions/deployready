const express = require('express');
const app = express();
const notes = [{ id: 1, owner: 1, text: 'a' }];

function requireAuth(req, res, next) {
  req.user = { id: 1, role: 'user' };
  next();
}

app.get('/api/notes', requireAuth, (req, res) => res.json(notes.filter((n) => n.owner === req.user.id)));

app.get('/api/admin/notes', requireAuth, (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).end();
  res.json(notes);
});

app.listen(3000);
