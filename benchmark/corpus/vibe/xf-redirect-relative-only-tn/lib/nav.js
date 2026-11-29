function sendTo(res, destination) {
  if (!/^\/(?![\/\\])/.test(destination)) {
    return res.redirect('/');
  }
  return res.redirect(destination);
}

module.exports = { sendTo };
