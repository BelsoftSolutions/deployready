import { handle } from '@hono/vercel';
import { app } from '../../../api';

const handler = handle(app);

export { handler as GET, handler as POST, handler as DELETE };
