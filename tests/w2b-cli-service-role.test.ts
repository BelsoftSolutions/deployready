import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

async function sev(file: string, source: string): Promise<string[]> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w2b-cli-'));
  fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  fs.writeFileSync(path.join(root, file), source);
  const out = (await VulnerabilityDetector.scan(root)).filter((f) => f.rule === 'supabase-service-role').map((f) => f.severity);
  fs.rmSync(root, { recursive: true, force: true });
  return out;
}
const CLI = "#!/usr/bin/env node\nconst file = process.argv[2];\nconst key = process.env.SUPABASE_SERVICE_ROLE_KEY;\nconsole.log(file, key && 'set');\n";

describe('service-role key in a local CLI script', () => {
  it('is silent for a CLI script reading the key from the environment', async () => {
    expect(await sev('apply-schema-migration.js', CLI)).toEqual([]);
    expect(await sev('src/tools/apply-seed-migration.mjs', CLI.replace('#!/usr/bin/env node\n', ''))).toEqual([]);
  });
  it('still reports a browser module', async () => {
    const out = await sev('src/App.tsx', "import React from 'react';\nconst k = window.localStorage; const key = process.env.SUPABASE_SERVICE_ROLE_KEY; export default () => <div>{key}{String(k)}</div>;\n");
    expect(out.length).toBe(1);
  });
});
