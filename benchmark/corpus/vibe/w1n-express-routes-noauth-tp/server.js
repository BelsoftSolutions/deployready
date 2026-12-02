const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
const requireAuth = (req, res, next) => { jwt.verify(req.headers.authorization, process.env.JWT_SECRET); next(); };
app.get('/api/me', requireAuth, (req, res) => res.json({}));
app.delete('/api/bookings/:id', async (req, res) => { await db.booking.destroy({ where: { id: req.params.id } }); res.json({ ok: true }); });
app.listen(3000);
