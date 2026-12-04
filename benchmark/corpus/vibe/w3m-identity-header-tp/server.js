const express = require('express');
const app = express();
app.use(express.json());
// The caller is whoever the x-user-id header says it is.
app.post('/api/rewards/claim', async (req, res) => {
  const userId = req.headers['x-user-id'];
  await db.rewards.update({ where: { userId }, data: { claimed: true } });
  res.json({ ok: true });
});
app.listen(3000);
