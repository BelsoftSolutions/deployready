import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';
import { isTestPath } from '../src/utils/pathContext';

// Real-app benchmark (0.7.1): supabase-service-role warned on generated Supabase types (`is_service_role`), on
// `lib/supabase/server.ts` and a server app, and on test utilities.
async function sev(file: string, src: string): Promise<string[]> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-sr-'));
  fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  fs.writeFileSync(path.join(root, file), src);
  const out = (await VulnerabilityDetector.scan(root)).filter((f) => f.rule === 'supabase-service-role').map((f) => f.severity);
  fs.rmSync(root, { recursive: true, force: true });
  return out;
}
const ADMIN = "import { createClient } from '@supabase/supabase-js';\nexport const admin = createClient(process.env.SUPABASE_URL!, process.env.SUPABASE_SERVICE_ROLE_KEY!);\n";

describe('supabase-service-role: server paths, generated types, test utilities', () => {
  it('skips generated types and server modules / apps', async () => {
    expect(await sev('src/integrations/supabase/types.ts', 'export type Database = { public: { Functions: { is_service_role: { Args: Record<PropertyKey, never>; Returns: boolean } } } };\n')).toEqual([]);
    expect(await sev('lib/supabase/server.ts', ADMIN)).toEqual([]);
    expect(await sev('apps/flamechart-server/src/ai-processor.ts', ADMIN)).toEqual([]);
  });
  it('test utilities are test code', async () => {
    expect(isTestPath('src/test-utils/supabase-test-client.ts')).toBe(true);
    expect(await sev('src/test-utils/supabase-test-client.ts', ADMIN)).toEqual([]);
  });
  it('an ambiguous lib module is info (an unprefixed env read is never inlined); a client component still warns', async () => {
    expect(await sev('lib/supabase.ts', ADMIN)).toEqual(['info']);
    expect(await sev('src/components/Admin.tsx', "'use client';\n" + ADMIN)).toEqual(['warning']);
  });
});
