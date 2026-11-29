const { UserDAO } = require('../data/user-dao');

module.exports = function (app, db) {
  const userDAO = new UserDAO(db);

  app.post('/login', (req, res) => {
    const { userName } = req.body;
    userDAO.getByName(userName, (err, user) => {
      if (err || !user) return res.status(401).send('invalid');
      res.json({ id: user._id });
    });
  });
};
