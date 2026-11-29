const express = require('express');
const { getItem, fetchAny } = require('../lib/items');

const router = express.Router();

router.get('/items/:id', async (req, res) => {
  res.json(await getItem(req.params.id));
});

router.get('/health', async (req, res) => {
  res.send(await fetchAny('https://status.example.com/ping'));
});

router.get('/by-number', async (req, res) => {
  res.send(await fetchAny(Number(req.query.n)));
});

module.exports = router;
