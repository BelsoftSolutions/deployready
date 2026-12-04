const express = require('express');
const router = express.Router();
router.delete('/:id', async (req, res) => {
  await db.item.deleteOne({ id: req.params.id });
  res.json({ ok: true });
});
module.exports = router;
