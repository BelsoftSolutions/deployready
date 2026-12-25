const express = require('express');
const jwt = require('jsonwebtoken');
const passport = require('passport');
const { trackAuthenticatedUser } = require('./lib/session');

const app = express();
app.use(trackAuthenticatedUser);

app.post('/api/login', (req, res) => res.json({ token: jwt.sign({ id: 1 }, process.env.JWT_KEY) }));
app.delete('/api/users/:id', async (req, res) => {
  await db.users.delete({ where: { id: req.params.id } });
  res.sendStatus(204);
});

app.get('/api/me', passport.authenticate('jwt'), (req, res) => res.json(req.user));
