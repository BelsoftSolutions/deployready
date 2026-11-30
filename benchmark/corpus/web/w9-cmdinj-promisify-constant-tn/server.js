const { promisify } = require('util');
const execAsync = promisify(require('child_process').exec);
const express = require('express');
const app = express();
app.get('/uptime', async (req, res) => {
  const { stdout } = await execAsync('uptime');
  res.send(stdout);
});
