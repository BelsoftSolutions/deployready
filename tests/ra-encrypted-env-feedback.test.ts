import { isEnvFile } from '../src/utils/FileWalker';
import { unauthenticatedRoutes } from '../src/analysis/routeAuth';
import type { Route } from '../src/types';

// Real-app benchmark (0.7.1): a committed `.env.example.encrypted` (dotenvx) was "committed .env", and a public,
// rate-limited feedback form route was "changes data with no auth check".
describe('encrypted env files and feedback routes', () => {
  it('encrypted env files are not env files', () => {
    expect(['.env.example.encrypted', '.env.production.enc', '.env.gpg', '.env.age'].map(isEnvFile)).toEqual([false, false, false, false]);
    expect(['.env', '.env.local', '.env.production'].map(isEnvFile)).toEqual([true, true, true]);
  });
  it('feedback and waitlist POSTs are public by design', () => {
    const rt = (p: string): Route => ({ method: 'POST', path: p, file: `app${p}/route.ts`, guarded: false } as Route);
    const sources = new Map([['lib/auth.ts', 'await getServerSession()']]);
    expect(unauthenticatedRoutes([rt('/api/feedback'), rt('/api/waitlist'), rt('/api/notes')], sources).map((u) => u.route.path)).toEqual(['/api/notes']);
  });
});
