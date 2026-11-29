const express = require('express');
const { MongoClient } = require('mongodb');

const app = express();
app.use(express.json());
MongoClient.connect(process.env.MONGO_URL).then((client) => {
  require('./routes/session')(app, client.db('app'));
});
app.listen(3000);
