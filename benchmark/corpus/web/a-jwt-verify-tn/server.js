const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();

function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
  } catch {
    return res.status(401).end();
  }
  req.user = jwt.decode(token);
  next();
}

app.get('/api/me', auth, (req, res) => res.json({ id: req.user.sub }));
app.listen(3000);
