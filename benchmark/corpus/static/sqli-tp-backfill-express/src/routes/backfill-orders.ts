import { Router } from 'express';
import { pool } from '../db';

export const router = Router();
router.post('/backfill', async (req, res) => {
  await pool.query(`UPDATE orders SET total = 0 WHERE shop = '${req.body.shop}'`);
  res.send('ok');
});
