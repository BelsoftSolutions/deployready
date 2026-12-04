import { createMiddleware } from 'hono/factory';

export const requireSession = createMiddleware(async (c, next) => {
  const session = c.req.header('x-session');
  if (!session) return c.json({ error: 'unauthorized' }, 401);
  await next();
});
