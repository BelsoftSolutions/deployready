const { execSync } = require('child_process');

app.get('/ls', (req, res) => {
  const out = execSync(`ls ${req.query.dir}`);
  res.send(out.toString());
});
