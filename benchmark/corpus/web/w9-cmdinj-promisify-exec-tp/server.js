const { promisify } = require('util');
const execAsync = promisify(require('child_process').exec);
const express = require('express');
const app = express();
app.get('/lookup', async (req, res) => {
  const { stdout } = await execAsync('nslookup ' + req.query.host);
  res.send(stdout);
});
