const express = require('express');
const app = express();

app.get('/api/preview', async (req, res) => {
  const r = await fetch(req.query.url);
  res.send(await r.text());
});

app.post('/api/import', async (req, res) => {
  const { feed } = req.body;
  const axios = require('axios');
  const out = await axios.get(feed);
  res.json(out.data);
});

app.listen(3000);
