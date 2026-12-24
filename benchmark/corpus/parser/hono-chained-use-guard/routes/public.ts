import { Hono } from 'hono';
export const publicRoutes = new Hono()
  .post('/notes', (c) => c.json({}));
