const header = '-----BEGIN PRIVATE KEY-----';
const footer = '-----END PRIVATE KEY-----';
module.exports = (b) => header + '\n' + b + '\n' + footer;
