const { promisify } = require('util');
const execAsync = promisify(require('child_process').exec);
const express = require('express');
const app = express();
const HOSTS = ['a.internal', 'b.internal'];
app.get('/lookup', async (req, res) => {
  const host = req.query.host;
  if (!HOSTS.includes(host)) return res.status(400).end();
  const { stdout } = await execAsync('nslookup ' + host);
  res.send(stdout);
});
