const express = require('express');
const users = require('../models/user');

const router = express.Router();

router.post('/forgot', async (req, res) => {
  const user = await users.findByEmail(req.body.email);
  res.json({ sent: Boolean(user) });
});

router.get('/stats', async (req, res) => {
  res.json({ n: await users.countByAge(req.query.age, req.query.label) });
});

module.exports = router;
