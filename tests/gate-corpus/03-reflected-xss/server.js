const express = require("express");
const app = express();
app.get("/api/search", (req, res) => res.send("<p>" + req.query.q + "</p>"));
app.listen(3456, "127.0.0.1");
