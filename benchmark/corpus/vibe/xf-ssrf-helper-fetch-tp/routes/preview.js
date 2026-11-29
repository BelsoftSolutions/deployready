const express = require('express');
const { fetchRemote } = require('../lib/http');

const router = express.Router();

router.get('/preview', async (req, res) => {
  const html = await fetchRemote(req.query.url);
  res.send(html);
});

module.exports = router;
