const express = require('express');
const app = express();
app.use(express.json());
async function ownedProject(req) {
  const p = await db.projects.findFirst({ where: { id: req.params.id, ownerId: req.session.userId } });
  return p;
}
app.post('/api/projects/:id/rename', async (req, res) => {
  const project = await ownedProject(req);
  if (!project) return res.status(404).json({});
  await db.projects.update({ where: { id: project.id }, data: { name: req.body.name } });
  res.json({ ok: true });
});
app.listen(3000);
