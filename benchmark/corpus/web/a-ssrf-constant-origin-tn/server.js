const express = require('express');
const app = express();

app.get('/api/users/:id', async (req, res) => {
  const r = await fetch(`https://api.example.com/v1/users/${encodeURIComponent(req.params.id)}`);
  res.json(await r.json());
});

app.get('/api/search', async (req, res) => {
  const r = await fetch('https://api.example.com/v1/search?q=' + encodeURIComponent(req.query.q));
  res.json(await r.json());
});

app.listen(3000);
