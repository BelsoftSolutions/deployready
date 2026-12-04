const express = require('express');
const mongoose = require('mongoose');
const User = mongoose.model('User', new mongoose.Schema({ email: String }));
const router = express.Router();

router.post('/lookup', async (req, res) => {
  const user = await User.findOne({ email: req.body.email });
  res.json({ found: !!user });
});

module.exports = router;
