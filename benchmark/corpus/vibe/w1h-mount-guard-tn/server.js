const express = require('express');
const { authMiddleware } = require('./mw');
const items = require('./routes/items');
const app = express();
app.use(authMiddleware);
app.use('/api/items', items);
app.listen(3000);
