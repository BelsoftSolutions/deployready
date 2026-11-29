import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';
import { IssueAggregator } from '../src/analysis/IssueAggregator';

describe('missing-auth-route detail', () => {
  it('carries endpoint and dedupeKey, and two routes in one file stay separate after aggregation', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sh-auth-'));
    fs.writeFileSync(
      path.join(root, 'server.js'),
      [
        "const express = require('express');",
        'const app = express();',
        "app.get('/api/admin/users', (req, res) => res.json([]));",
        "app.delete('/api/items/:id', (req, res) => res.json({ ok: true }));",
      ].join('\n'),
    );
    const raw = (await VulnerabilityDetector.scan(root)).filter((f) => f.rule === 'missing-auth-route');
    expect(raw.length).toBe(2);
    for (const f of raw) {
      expect(f.endpoint).toMatch(/^(GET|DELETE) \/api\//);
      expect(f.dedupeKey).toBe(f.endpoint);
    }
    // Same file AND the same (absent) line: only endpoint/dedupeKey keep them apart.
    const noLine = raw.map((f) => ({ ...f, line: undefined }));
    const out = IssueAggregator.process(noLine).findings.filter((f) => f.rule === 'missing-auth-route');
    expect(out.length).toBe(2);
    expect(new Set(out.map((f) => f.endpoint)).size).toBe(2);
  });
});
