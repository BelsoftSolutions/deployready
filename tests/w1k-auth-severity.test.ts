import { scanFiles, byRule } from './w2-helpers';

const sev = (f: Awaited<ReturnType<typeof scanFiles>>): string[] => byRule(f, 'missing-auth-route').map((x) => x.severity);
const DEL = 'export async function DELETE(req: Request, { params }: any) {\n  await prisma.order.delete({ where: { id: params.id } });\n  return Response.json({ ok: true });\n}\n';
const PKG = '{"dependencies":{"next":"14.0.0"}}';

describe('w1k: missing-auth-route is critical only with no auth model anywhere', () => {
  it('critical: public web service, no auth anywhere, sensitive delete', async () => {
    const f = await scanFiles({ 'package.json': PKG, 'app/api/orders/[id]/route.ts': DEL });
    expect(sev(f)).toEqual(['critical']);
  });

  it('warning with the "ignore if guarded elsewhere" wording when an auth model exists elsewhere', async () => {
    const f = await scanFiles({ 'package.json': PKG, 'lib/auth.ts': "import NextAuth from 'next-auth';\nexport const u = () => getServerSession();\n", 'app/api/orders/[id]/route.ts': DEL });
    const hits = byRule(f, 'missing-auth-route');
    expect(hits.map((x) => x.severity)).toEqual(['warning']);
    expect(hits[0]!.description).toContain('no sign-in check found in this handler');
    expect(hits[0]!.description).toContain('wrapper, decorator, middleware or layout already guards it, ignore this');
  });
});
