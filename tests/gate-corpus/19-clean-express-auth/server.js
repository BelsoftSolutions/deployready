const express = require("express");
const jwt = require("jsonwebtoken");
const app = express();
app.use(express.json());
function requireAuth(req, res, next) {
  try {
    const token = (req.headers.authorization || "").replace("Bearer ", "");
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "unauthorized" });
  }
}
app.get("/health", (_req, res) => res.json({ ok: true }));
app.get("/api/notes", requireAuth, (req, res) => res.json({ owner: req.user.sub, notes: [] }));
app.get("/api/search", requireAuth, (req, res) => {
  const q = String(req.query.q || "").replace(/[<>&"']/g, "");
  res.json({ q });
});
app.listen(3000);
