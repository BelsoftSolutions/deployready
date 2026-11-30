const { promisify } = require('util');
const { execFile } = require('child_process');
const execFileAsync = promisify(execFile);
const express = require('express');
const app = express();
app.get('/lookup', async (req, res) => {
  const { stdout } = await execFileAsync('nslookup', [String(req.query.host)]);
  res.send(stdout);
});
