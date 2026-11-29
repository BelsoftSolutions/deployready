import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

// Real-app benchmark (0.7.1): routers built by a factory and mounted behind auth
// (`v1.use('/budgets', auth.authenticate, budgetRoutes(controllers))`) were reported as unauthenticated DELETEs.
async function missingAuth(index: string): Promise<string[]> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-factory-'));
  fs.mkdirSync(path.join(dir, 'routes'));
  fs.writeFileSync(path.join(dir, 'package.json'), '{"dependencies":{"express":"^4.19.2"}}');
  fs.writeFileSync(path.join(dir, 'routes', 'budgets.js'), [
    "const express = require('express');",
    'const router = express.Router();',
    'module.exports = (controllers) => {',
    "  router.delete('/:id', controllers.budget.remove);",
    '  return router;',
    '};',
  ].join('\n'));
  fs.writeFileSync(path.join(dir, 'routes', 'index.js'), index);
  const f = await VulnerabilityDetector.scan(dir);
  fs.rmSync(dir, { recursive: true, force: true });
  return f.filter((x) => x.rule === 'missing-auth-route').map((x) => x.endpoint ?? '');
}

describe('router factories mounted behind auth', () => {
  it('a factory mounted with auth middleware is guarded', async () => {
    expect(await missingAuth([
      "const express = require('express');",
      "const budgetRoutes = require('./budgets');",
      'module.exports = (controllers, middleware) => {',
      '  const v1 = express.Router();',
      "  v1.use('/budgets', middleware.auth.authenticate, budgetRoutes(controllers));",
      '  return v1;',
      '};',
    ].join('\n'))).toEqual([]);
  });
  it('the same factory mounted without auth is still reported', async () => {
    expect(await missingAuth([
      "const express = require('express');",
      "const budgetRoutes = require('./budgets');",
      'const v1 = express.Router();',
      "v1.use('/budgets', budgetRoutes(controllers));",
      "v1.post('/login', (req, res) => res.end());",
      "v1.get('/me', requireAuth, (req, res) => res.end());",
    ].join('\n'))).toEqual(['DELETE /budgets/:id']);
  });
});
