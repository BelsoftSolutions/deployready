import express from 'express';
import { migrateTenant } from './db/migrate-tenant';
import { db } from './db';

const app = express();
app.post('/tenants', async (req, res) => {
  await migrateTenant(db, req.body.name);
  res.send('ok');
});
