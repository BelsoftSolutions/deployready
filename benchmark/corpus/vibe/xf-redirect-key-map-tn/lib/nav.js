const DESTINATIONS = { home: '/', docs: '/docs', billing: '/account/billing' };

function sendTo(res, key) {
  res.redirect(DESTINATIONS[key] || '/');
}

module.exports = { sendTo };
