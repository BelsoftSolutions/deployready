import express from 'express';
import goto from '../lib/goto.js';

const router = express.Router();

router.post('/logout', (req, res) => {
  const { returnTo } = req.body;
  goto(res, returnTo);
});

export default router;
