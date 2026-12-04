const express = require("express");
const app = express();
app.get("/api/search", (req, res) => res.send("<p>" + req.query.q + "</p>"));
app.get("/hello/:name", (req, res) => {
  const name = req.params.name;
  res.send(`<h1>Hello ${name}</h1>`);
});
app.listen(3456, "127.0.0.1");
