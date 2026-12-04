import { envDefaultCredential } from '../src/analysis/vuln/envDefaultCredential';

const sev = (p: string, s: string): string[] => envDefaultCredential(p, s).map((f) => `${f.rule}:${f.severity}`);
const lit = 'admin' + '123'; // weak default, built at runtime

describe('default credential fallback', () => {
  it('critical in a route that compares the request password with the fallback', () => {
    const src = `export async function POST(req: Request) {\n  const { password } = await req.json();\n  const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '${lit}';\n  if (password !== ADMIN_PASSWORD) return new Response('no', { status: 401 });\n  return Response.json({ ok: true });\n}\n`;
    expect(sev('app/api/login/route.ts', src)).toEqual(['hardcoded-secret:critical']);
  });
  it('critical in an Edge Function with Deno.env.get ?? literal inline', () => {
    const src = `Deno.serve(async (req) => {\n  const body = await req.json();\n  if (body.password === (Deno.env.get('ADMIN_PASSWORD') ?? 'changeme')) return new Response('ok');\n  return new Response('no', { status: 401 });\n});\n`;
    expect(sev('supabase/functions/admin-login/index.ts', src)).toEqual(['hardcoded-secret:critical']);
  });
  it('warning when the comparison is not against request input', () => {
    const src = `const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '${lit}';\nexport function check(candidate: string) {\n  return candidate === ADMIN_PASSWORD;\n}\n`;
    expect(sev('lib/admin.ts', src)).toEqual(['hardcoded-secret:warning']);
  });
  it('does not fire without a fallback, for non-secret names, short or placeholder literals, or no comparison', () => {
    expect(sev('lib/a.ts', "const P = process.env.ADMIN_PASSWORD;\nexport const ok = (x: string) => x === P;\n")).toEqual([]);
    expect(sev('lib/a.ts', "const P = process.env.APP_MODE || 'production';\nexport const ok = (x: string) => x === P;\n")).toEqual([]);
    expect(sev('lib/a.ts', "const P = process.env.ADMIN_PASSWORD || 'abc';\nexport const ok = (x: string) => x === P;\n")).toEqual([]);
    expect(sev('lib/a.ts', "const P = process.env.ADMIN_PASSWORD || 'your-password-here';\nexport const ok = (x: string) => x === P;\n")).toEqual([]);
    expect(sev('lib/a.ts', `const P = process.env.ADMIN_PASSWORD || '${lit}';\nexport const show = () => console.log(P.length);\n`)).toEqual([]);
  });
  it('never prints the literal', () => {
    const src = `const P = process.env.ADMIN_PASSWORD || '${lit}';\nexport const ok = (x: string) => x === P;\n`;
    expect(JSON.stringify(envDefaultCredential('lib/a.ts', src))).not.toContain(lit);
  });
});
