import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { DeployReadyTools } from '../src/mcp/tools';

describe('w4 MCP results carry the plain-English fields and keep the old ones', () => {
  it('scan summaries add whatCanHappen; get_finding adds whatCanHappen, verify and fix.steps', async () => {
    const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w4-mcp-')));
    fs.writeFileSync(path.join(root, 'app.js'), "const crypto = require('crypto');\nconst pwd = 'x';\nmodule.exports = crypto.createHash('md5').update(pwd + 'password');\n");
    const t = new DeployReadyTools(root, {});
    const res = await t.scan({});
    expect(res.findings.length).toBeGreaterThan(0);
    const first = res.findings[0]!;
    for (const k of ['id', 'rule', 'severity', 'title', 'source']) expect(first).toHaveProperty(k);
    expect(typeof first.whatCanHappen).toBe('string');
    const detail = (await t.getFinding({ id: first.id })) as Record<string, unknown> & { fix: Record<string, unknown> };
    expect(typeof detail.whatCanHappen).toBe('string');
    expect(String(detail.verify)).toContain('deployready verify');
    expect(detail.fix.recommendation).toBeTruthy();
    expect(String(detail.fix.steps).length).toBeGreaterThan(10);
    expect(detail.fixPrompt).toBeTruthy();
  });
});
