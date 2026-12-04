const util = require('util');
const child_process = require('child_process');
const run = util.promisify(child_process.exec);
const express = require('express');
const app = express();
app.post('/convert', express.json(), async (req, res) => {
  const input = req.body.file;
  const cmd = `convert ${input} out.png`;
  await run(cmd);
  res.send('ok');
});
