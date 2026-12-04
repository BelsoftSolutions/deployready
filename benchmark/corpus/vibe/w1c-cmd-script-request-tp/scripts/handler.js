const { execSync } = require('child_process');

exports.convert = (req) => execSync(`convert ${req.body.file} out.png`);
