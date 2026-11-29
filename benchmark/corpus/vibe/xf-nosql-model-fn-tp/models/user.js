const mongoose = require('mongoose');

const User = mongoose.model('User', new mongoose.Schema({ email: String, passwordHash: String }));

exports.findByEmail = function (email) {
  return User.findOne({ email });
};
