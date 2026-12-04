export async function POST(req: Request) {
  const { password } = await req.json();
  const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'letmein-default';
  if (password !== ADMIN_PASSWORD) return new Response('no', { status: 401 });
  return Response.json({ ok: true });
}
