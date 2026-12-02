const express = require("express");
const app = express();
app.get("/api/debug/config", (req, res) => {
  const clientSecret = process.env.CLOUD_CLIENT_SECRET;
  res.json({
    CLOUD_CLIENT_SECRET: clientSecret ? `${clientSecret.substring(0, 8)}...` : "MISSING",
  });
});
app.listen(3000);
