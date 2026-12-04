import { Hono } from 'hono';
import { requireSession } from './session';

export const app = new Hono().basePath('/api');
app.use('/items/*', requireSession);
app.get('/items', (c) => c.json([]));
