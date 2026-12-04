const express = require('express');
const mongoose = require('mongoose');
const { z } = require('zod');
const User = mongoose.model('User', new mongoose.Schema({ email: String }));
const schema = z.object({ email: z.string().email() });
const router = express.Router();

router.post('/lookup', async (req, res) => {
  const body = schema.parse(req.body);
  const user = await User.findOne({ email: req.body.email });
  res.json({ found: !!user, email: body.email });
});

module.exports = router;
