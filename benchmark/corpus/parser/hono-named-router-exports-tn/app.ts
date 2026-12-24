import { Hono } from 'hono';
import { requireUser } from './auth';
import { avatarRoutes, photoRoutes } from './routes/photo.js';

export default new Hono()
  .route('/avatars', avatarRoutes('files'))
  .use(requireUser)
  .route('/me/photo', photoRoutes('files'));
