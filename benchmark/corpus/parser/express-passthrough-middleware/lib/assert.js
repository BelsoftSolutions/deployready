exports.assertSignedIn = (req) => {
  if (!req.session.userId) throw new Error('signed out');
};
