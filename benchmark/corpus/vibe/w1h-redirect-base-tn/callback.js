const express = require('express');
const app = express();
app.get('/callback', (req, res) => {
  const base = process.env.APP_URL || `https://${req.headers.host}`;
  res.redirect(`${base}/settings?status=error&reason=${encodeURIComponent(req.query.error)}`);
});
app.listen(3000);
