const express = require('express');
const cors = require('cors');
const app = express();

app.use(cors({ origin: true, credentials: true }));

app.get('/api/me', (req, res) => res.json({ ok: true }));
app.listen(3000);
