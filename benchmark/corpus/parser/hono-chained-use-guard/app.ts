import { Hono } from 'hono';
import { requireUser } from './auth';
import { meRoutes } from './routes/me.js';
import { publicRoutes } from './routes/public.js';

const api = new Hono()
  .use(requireUser)
  .route('/me', meRoutes)
  .post('/things', (c) => c.json({}));

export default new Hono()
  .route('/public', publicRoutes)
  .route('/api', api);
