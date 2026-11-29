const express = require('express');
const mongoSanitize = require('express-mongo-sanitize');
const mongoose = require('mongoose');
const app = express();
app.use(express.json());
app.use(mongoSanitize());
const User = mongoose.model('User', new mongoose.Schema({ username: String }));

app.post('/find', async (req, res) => {
  res.json(await User.findOne({ username: req.body.username }));
});

app.listen(3000);
