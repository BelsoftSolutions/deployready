const express = require('express');
const { MongoClient } = require('mongodb');
const { UserDAO } = require('./data/user-dao');

const app = express();
app.use(express.json());

MongoClient.connect(process.env.MONGO_URL).then((client) => {
  const userDAO = new UserDAO(client.db('app'));
  app.post('/lookup', (req, res) => {
    userDAO.getByName(String(req.body.userName), (err, user) => {
      res.json({ found: Boolean(user) });
    });
  });
  app.get('/user/:id', (req, res) => {
    userDAO.getById(req.params.id, (err, user) => res.json(user || {}));
  });
});
app.listen(3000);
