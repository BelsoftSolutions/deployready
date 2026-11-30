const { spawn } = require('child_process');
const express = require('express');
const app = express();
app.get('/ls', (req, res) => {
  const p = spawn('ls ' + req.query.dir, { shell: true });
  p.stdout.pipe(res);
});
