const express = require("express");
const app = express();
app.use(express.json());
app.get("/api/admin/users", (req, res) => res.json([{ id: 1 }]));
app.delete("/api/admin/users/:id", (req, res) => res.json({ ok: true }));
app.listen(3456, "127.0.0.1");
