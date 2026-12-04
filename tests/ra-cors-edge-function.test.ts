import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

// Real-app benchmark (0.7.1): 218 of 272 cors-wildcard warnings were the documented Supabase Edge Function corsHeaders.
async function sev(file: string): Promise<string[]> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-cors-'));
  fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  fs.writeFileSync(path.join(root, file), "export const corsHeaders = {\n  'Access-Control-Allow-Origin': '*',\n  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',\n};\n");
  const out = (await VulnerabilityDetector.scan(root)).filter((f) => f.rule === 'cors-wildcard').map((f) => f.severity);
  fs.rmSync(root, { recursive: true, force: true });
  return out;
}

describe('cors-wildcard on Supabase Edge Functions', () => {
  it('is info in supabase/functions and on an API without credentials', async () => {
    expect(await sev('supabase/functions/_shared/cors.ts')).toEqual(['info']);
    expect(await sev('server/cors.ts')).toEqual(['info']);
  });
});
