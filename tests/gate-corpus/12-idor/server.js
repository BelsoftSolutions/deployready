const app = require("express")();
const requireAuth = (req, res, next) => next();
app.get("/api/orders", requireAuth, async (req, res) => res.json(await db.orders.findAll({ where: { userId: req.user.id } })));
app.get("/api/orders/:id", requireAuth, async (req, res) => {
  res.json(await db.orders.findByPk(req.params.id));
});
app.listen(3000);
