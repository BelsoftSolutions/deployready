const express = require('express');
const { fetchRemote } = require('../lib/http');

const router = express.Router();

router.get('/preview', async (req, res) => {
  try {
    res.send(await fetchRemote(req.query.url));
  } catch (err) {
    res.status(400).send('bad url');
  }
});

module.exports = router;
