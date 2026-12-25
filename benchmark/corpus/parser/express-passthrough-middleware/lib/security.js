const jwt = require('jsonwebtoken');
const { expressjwt } = require('express-jwt');
const { assertSignedIn } = require('./assert');

const users = new Map();

// Only remembers who is signed in; every request goes on.
exports.updateAuthenticatedUsers = () => (req, res, next) => {
  const token = req.cookies.token;
  if (token && !users.has(token)) {
    jwt.verify(token, process.env.JWT_KEY, (err, decoded) => {
      if (!err) users.set(token, decoded);
    });
  }
  next();
};

exports.requireAccountingRole = () => (req, res, next) => {
  if (users.get(req.cookies.token)?.role === 'accounting') {
    next();
  } else {
    res.status(403).json({ error: 'forbidden' });
  }
};

exports.requireAuthThrows = (req, res, next) => {
  assertSignedIn(req);
  next();
};

exports.isAuthorized = () => expressjwt({ secret: process.env.JWT_KEY, algorithms: ['HS256'] });
