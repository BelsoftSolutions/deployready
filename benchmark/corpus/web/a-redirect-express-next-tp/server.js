const express = require('express');
const app = express();

app.get('/go', (req, res) => {
  res.redirect(req.query.next);
});

app.get('/logout', (req, res) => {
  const back = req.query.returnTo;
  res.redirect(302, back);
});

app.listen(3000);
