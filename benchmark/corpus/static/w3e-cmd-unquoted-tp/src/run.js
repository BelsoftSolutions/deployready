const { exec } = require('child_process');
const express = require('express');
const app = express();
app.get('/ls', (req, res) => {
  exec(`ls ${req.query.dir}`, (e, out) => res.send(out));
});
