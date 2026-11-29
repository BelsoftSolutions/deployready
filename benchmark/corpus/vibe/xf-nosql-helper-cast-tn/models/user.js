const mongoose = require('mongoose');

const User = mongoose.model('User', new mongoose.Schema({ email: String, age: Number }));

exports.findByEmail = function (email) {
  return User.findOne({ email: String(email) });
};

exports.countByAge = function (age, label) {
  console.log('counting', label);
  return User.countDocuments({ age: Number(age) });
};
