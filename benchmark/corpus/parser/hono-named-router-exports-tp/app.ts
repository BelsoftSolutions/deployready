import { Hono } from 'hono';
import { requireUser } from './auth';
import { avatarRoutes, photoRoutes } from './routes/photo.js';

export default new Hono()
  .route('/photo', photoRoutes('files'))
  .use(requireUser)
  .route('/me/avatars', avatarRoutes('files'));
