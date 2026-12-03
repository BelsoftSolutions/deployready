const express = require("express");
const escapeHtml = require("escape-html");
const app = express();
app.get("/api/search", (req, res) => res.send("<p>" + escapeHtml(req.query.q) + "</p>"));
app.get("/api/echo", (req, res) => {
  res.type("text/plain");
  res.send("You said: " + req.query.q);
});
app.get("/api/n", (req, res) => res.json({ q: req.query.q }));
app.get("/hello/:name", (req, res) => {
  const name = String(req.params.name).replace(/[<>&"']/g, "");
  res.send(`<h1>Hello ${escapeHtml(name)}</h1>`);
});
app.get("/static", (req, res) => res.send("<p>Welcome</p>"));
app.listen(3456, "127.0.0.1");
