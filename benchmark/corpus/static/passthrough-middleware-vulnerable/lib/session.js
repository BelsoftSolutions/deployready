exports.trackAuthenticatedUser = (req, res, next) => {
  res.locals.signedIn = Boolean(req.cookies.token);
  next();
};
