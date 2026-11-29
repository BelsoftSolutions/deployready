const express = require('express');
const cors = require('cors');
const app = express();
const allowed = ['https://app.example.com'];

app.use(cors({ origin: 'https://app.example.com', credentials: true }));
app.use('/embed', cors({
  origin: (origin, cb) => {
    if (!origin || allowed.includes(origin)) return cb(null, true);
    return cb(new Error('Not allowed by CORS'));
  },
  credentials: true,
}));

app.listen(3000);
