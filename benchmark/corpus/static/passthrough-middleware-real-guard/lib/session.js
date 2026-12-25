exports.trackAuthenticatedUser = (req, res, next) => {
  if (!req.cookies.token) return res.sendStatus(401);
  next();
};
