const express = require('express');
const mongoose = require('mongoose');
const app = express();
app.use(express.json());
const User = mongoose.model('User', new mongoose.Schema({ username: String, password: String, age: Number }));

app.post('/login', async (req, res) => {
  const user = await User.findOne({ username: String(req.body.username) });
  if (!user) return res.status(401).end();
  res.json({ ok: true });
});

app.get('/adults', async (req, res) => {
  const min = Number(req.query.min);
  res.json(await User.find({ age: { $gte: min } }));
});

app.get('/same', async (req, res) => {
  res.json(await User.find({ $where: 'this.createdAt == this.updatedAt' }));
});

app.listen(3000);
