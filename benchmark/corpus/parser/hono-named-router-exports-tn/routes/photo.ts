import { Hono } from 'hono';

export const photoRoutes = (dir: string) =>
  new Hono()
    .put('/', (c) => c.json({ dir }))
    .delete('/', (c) => c.json({}));

export const avatarRoutes = (dir: string) => new Hono().get('/:file', (c) => c.json({ dir }));
