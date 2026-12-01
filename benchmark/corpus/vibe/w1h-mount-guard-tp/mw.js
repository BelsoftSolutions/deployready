const jwt = require('jsonwebtoken');
exports.authMiddleware = (req, res, next) => {
  try { req.user = jwt.verify((req.headers.authorization || '').slice(7), process.env.JWT_SECRET); next(); } catch { res.status(401).end(); }
};
