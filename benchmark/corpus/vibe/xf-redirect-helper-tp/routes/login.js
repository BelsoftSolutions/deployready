const express = require('express');
const { sendTo } = require('../lib/nav');

const router = express.Router();

router.get('/after-login', (req, res) => {
  sendTo(res, req.query.next);
});

module.exports = router;
