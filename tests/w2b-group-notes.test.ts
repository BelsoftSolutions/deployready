import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

const CORS = "export const corsHeaders = { 'Access-Control-Allow-Origin': '*' };\n";

async function run(files: string[]): Promise<{ title: string; description: string; file?: string }[]> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w2b-cors-'));
  for (const f of files) {
    fs.mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
    fs.writeFileSync(path.join(root, f), CORS);
  }
  const out = (await VulnerabilityDetector.scan(root)).filter((f) => f.rule === 'cors-wildcard');
  fs.rmSync(root, { recursive: true, force: true });
  return out;
}

describe('grouped CORS notes', () => {
  it('collapses identical Edge Function notes into one finding with a count and file list', async () => {
    const out = await run(['a', 'b', 'c'].map((n) => `supabase/functions/${n}/index.ts`));
    expect(out).toHaveLength(1);
    expect(out[0]!.title).toMatch(/\(3 files\)/);
    for (const n of ['a', 'b', 'c']) expect(out[0]!.description).toContain(`supabase/functions/${n}/index.ts`);
  });
  it('a single note is left alone', async () => {
    const out = await run(['supabase/functions/a/index.ts']);
    expect(out).toHaveLength(1);
    expect(out[0]!.title).not.toMatch(/files\)/);
  });
});
