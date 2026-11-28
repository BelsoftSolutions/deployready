const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();

function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  const payload = jwt.decode(token);
  if (!payload) return res.status(401).end();
  req.user = payload;
  next();
}

app.get('/api/me', auth, (req, res) => res.json({ id: req.user.sub }));
app.listen(3000);
