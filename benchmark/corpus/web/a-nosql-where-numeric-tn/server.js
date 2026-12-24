const express = require('express');
const mongoose = require('mongoose');
const app = express();
const Review = mongoose.model('Review', new mongoose.Schema({ product: String, text: String }));

app.get('/reviews/:id', async (req, res) => {
  const id = Number(req.params.id);
  const rows = await Review.find({ $where: 'this.product == ' + id });
  res.json(rows);
});

app.listen(3000);
