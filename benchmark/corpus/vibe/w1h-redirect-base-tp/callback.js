const express = require('express');
const app = express();
app.get('/callback', (req, res) => {
  const base = req.query.next;
  res.redirect(`${base}/settings?status=ok`);
});
app.listen(3000);
