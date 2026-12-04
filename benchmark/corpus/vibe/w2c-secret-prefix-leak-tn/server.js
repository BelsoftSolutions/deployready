const express = require("express");
const app = express();
app.get("/api/debug/config", (req, res) => {
  const clientSecret = process.env.CLOUD_CLIENT_SECRET;
  res.json({ configured: Boolean(clientSecret) });
});
app.get("/api/build", (req, res) => {
  const sha = process.env.GIT_SHA || "";
  res.json({ build: sha.substring(0, 7) });
});
app.listen(3000);
