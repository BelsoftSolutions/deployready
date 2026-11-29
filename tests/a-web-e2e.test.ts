import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

describe('web checks wired into the static scan', () => {
  it('reports every web rule through VulnerabilityDetector.scan and keeps safe twins quiet', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-web-'));
    try {
      fs.writeFileSync(
        path.join(dir, 'server.js'),
        [
          "const express = require('express');",
          "const jwt = require('jsonwebtoken');",
          'const app = express();',
          "const notes = [{ id: 1, owner: 1 }];",
          "function requireAuth(req, res, next) { req.user = jwt.decode(req.headers.authorization); next(); }",
          "app.get('/p', async (req, res) => { await fetch(req.query.url); });",
          "app.get('/go', (req, res) => res.redirect(req.query.next));",
          "app.use((req, res, next) => { res.setHeader('Access-Control-Allow-Origin', req.headers.origin); next(); });",
          "app.get('/api/notes', requireAuth, (req, res) => res.json(notes));",
          "app.get('/ok', async (req, res) => { await fetch('https://api.example.com/x/' + encodeURIComponent(req.query.id)); res.redirect('/done'); });",
        ].join('\n'),
      );
      fs.mkdirSync(path.join(dir, 'app'));
      fs.writeFileSync(path.join(dir, 'app', 'actions.ts'), "'use server';\nexport async function del(id: string) { await prisma.post.delete({ where: { id } }); }\n");
      const findings = await VulnerabilityDetector.scan(dir);
      const rules = findings.map((f) => `${f.rule}@${f.file}:${f.line}`);
      expect(rules).toEqual(expect.arrayContaining(['ssrf@server.js:6', 'open-redirect@server.js:7', 'cors-reflected-origin@server.js:8', 'jwt-decode-as-auth@server.js:5', 'unscoped-list-query@server.js:9', 'server-action-no-auth@app/actions.ts:2']));
      expect(rules.filter((r) => r.startsWith('ssrf') || r.startsWith('open-redirect'))).toHaveLength(2);
      const one = findings.find((f) => f.rule === 'ssrf')!;
      expect(one).toMatchObject({ severity: 'critical', cwe: 'CWE-918', owasp: 'A01:2025', source: 'static', category: 'security' });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
