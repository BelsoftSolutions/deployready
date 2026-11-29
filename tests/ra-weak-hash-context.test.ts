import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';
import { unauthenticatedRoutes } from '../src/analysis/routeAuth';
import type { Route } from '../src/types';

// Real-app benchmark (0.7.1): MD5 / SHA-1 used for dedupe ids and the HaveIBeenPwned range API were warnings, and a
// public reCAPTCHA verify route was "changes data with no auth check".
async function hits(file: string, src: string): Promise<string[]> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-wh-'));
  fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
  fs.writeFileSync(path.join(root, file), src);
  const out = (await VulnerabilityDetector.scan(root)).filter((f) => /weak-hash/.test(f.rule)).map((f) => f.severity);
  fs.rmSync(root, { recursive: true, force: true });
  return out;
}

describe('weak-hash context', () => {
  it('ids and cache keys are info', async () => {
    expect(await hits('scrapers/upwork.py', 'import hashlib\ndef job_id(url):\n    return hashlib.md5(url.encode()).hexdigest()[:16]\n')).toEqual(['info']);
    expect(await hits('lib/cache.ts', "import crypto from 'crypto';\nexport const cacheKey = (s: string) => crypto.createHash('md5').update(s).digest('hex');\n")).toEqual(['info']);
  });
  it('passwords and signatures stay warnings', async () => {
    expect(await hits('lib/auth.ts', "import crypto from 'crypto';\nexport const hashPassword = (password: string) => crypto.createHash('sha1').update(password).digest('hex');\n")).toEqual(['warning']);
    expect(await hits('app.py', 'import hashlib\ndef store(password):\n    return hashlib.md5(password.encode()).hexdigest()\n')).toEqual(['warning']);
  });
  it('the HaveIBeenPwned k-anonymity check is skipped', async () => {
    const src = "// HaveIBeenPwned password check\nconst sha1 = crypto.createHash('sha1').update(newPassword).digest('hex').toUpperCase();\nconst prefix = sha1.slice(0, 5);\nawait fetch(`https://api.pwnedpasswords.com/range/${prefix}`);\n";
    expect(await hits('src/app/api/unlock/route.ts', src)).toEqual([]);
  });
});

describe('captcha routes are public by design', () => {
  it('a recaptcha verify POST is not missing auth', () => {
    const r = { method: 'POST', path: '/api/recaptcha-verify', file: 'src/app/api/recaptcha-verify/route.ts', guarded: false } as Route;
    const sources = new Map([[r.file, 'export async function POST(req) { return Response.json({}) }'], ['lib/x.ts', 'await getServerSession()']]);
    expect(unauthenticatedRoutes([r], sources)).toEqual([]);
  });
});
