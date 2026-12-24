import { Hono } from 'hono';
export const meRoutes = new Hono()
  .patch('/settings', (c) => c.json({}));
