function UserDAO(db) {
  const usersCol = db.collection('users');

  this.getByName = function (userName, callback) {
    usersCol.findOne({ userName: userName }, callback);
  };

  this.getById = function (id, callback) {
    usersCol.findOne({ _id: parseInt(id, 10) }, callback);
  };
}

module.exports = { UserDAO };
