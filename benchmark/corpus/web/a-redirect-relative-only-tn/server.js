const express = require('express');
const app = express();

function safeNext(value) {
  if (typeof value !== 'string') return '/';
  if (!value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\')) return '/';
  return value;
}

app.get('/go', (req, res) => {
  const next = req.query.next;
  if (typeof next !== 'string' || !next.startsWith('/') || next.startsWith('//') || next.startsWith('/\\')) {
    return res.redirect('/');
  }
  res.redirect(next);
});

app.get('/done', (req, res) => res.redirect(`/items/${req.query.id}`));

app.listen(3000);
