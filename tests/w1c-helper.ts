import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

/** Scan a throwaway project made of `files` and return `rule:severity` for the given rule(s). */
export async function scanRules(files: Record<string, string>, rules: string[]): Promise<string[]> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-w1c-'));
  try {
    for (const [rel, src] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
      fs.writeFileSync(path.join(root, rel), src);
    }
    const found = await VulnerabilityDetector.scan(root);
    return found.filter((f) => rules.includes(f.rule)).map((f) => `${f.rule}:${f.severity}`);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}
