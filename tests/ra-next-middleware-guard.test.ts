import { nextMiddlewareGuards, unauthenticatedRoutes } from '../src/analysis/routeAuth';
import type { Route } from '../src/types';

// Real-app benchmark (0.7.1): Clerk middleware guarded /admin(.*) and admin API routes checked a shared-secret header,
// but every admin page and route was a critical "reachable with no auth check".
const mw = [
  "import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';",
  "const isAdminRoute = createRouteMatcher(['/admin(.*)', '/dashboard/:path*']);",
  "const isPublicRoute = createRouteMatcher(['/', '/admin-docs(.*)']);",
  'export default clerkMiddleware(async (auth, req) => {',
  '  if (isAdminRoute(req)) { const { sessionClaims } = await auth(); if (sessionClaims?.metadata?.role !== "admin") return Response.redirect(new URL("/", req.url)); }',
  '});',
].join('\n');
const r = (path: string, file: string, method = 'GET'): Route => ({ method, path, file, guarded: false } as Route);

describe('Next.js middleware and shared-secret guards', () => {
  it('reads createRouteMatcher patterns used with a role check', () => {
    const g = nextMiddlewareGuards(new Map([['src/middleware.ts', mw]]));
    const hit = (p: string): boolean => g.some((re) => re.test(p));
    expect([hit('/admin'), hit('/admin/jobs'), hit('/dashboard/x/y'), hit('/api/admin'), hit('/administrator')]).toEqual([true, true, true, false, true]);
    expect(hit('/admin-docs')).toBe(true); // covered by '/admin(.*)' itself, not by the public matcher
  });
  it('suppresses middleware-covered admin pages, keeps uncovered admin APIs, honours shared-secret headers', () => {
    const sources = new Map([
      ['src/middleware.ts', mw],
      ['src/app/admin/stats/page.tsx', 'export default function Page() { return null }'],
      ['src/app/api/admin/images/route.ts', 'export async function GET() { return Response.json([]) }'],
      ['app/api/admin/broadcast/route.ts', "export async function POST(request) { const secret = request.headers.get('x-admin-secret'); if (secret !== process.env.ADMIN_API_KEY) return new Response(null, { status: 401 }); }"],
    ]);
    const out = unauthenticatedRoutes([r('/admin/stats', 'src/app/admin/stats/page.tsx'), r('/api/admin/images', 'src/app/api/admin/images/route.ts'), r('/api/admin/broadcast', 'app/api/admin/broadcast/route.ts', 'POST')], sources);
    expect(out.map((u) => u.route.path)).toEqual(['/api/admin/images']);
  });
});

// Real-app benchmark (0.7.1): `if (!isPublicRoute(req)) await auth.protect()` protects every other path.
describe('Clerk protect-all-but-public middleware', () => {
  const mw2 = [
    "import { clerkMiddleware, createRouteMatcher } from '@clerk/nextjs/server';",
    "const isPublicRoute = createRouteMatcher(['/', '/sign-in(.*)', '/api/blogs(.*)']);",
    "const isAdminRoute = createRouteMatcher(['/admin(.*)']);",
    'export default clerkMiddleware(async (auth, request) => {',
    '  if (!isPublicRoute(request)) {',
    '    await auth.protect();',
    '  }',
    '});',
  ].join('\n');
  it('non-public routes are signed-in; admin APIs without a role check become a warning', () => {
    const sources = new Map([
      ['src/middleware.ts', mw2],
      ['src/app/api/notes/[id]/route.ts', 'export async function DELETE() { return new Response(null) }'],
      ['src/app/api/admin/images/route.ts', 'export async function GET() { return Response.json([]) }'],
      ['src/app/api/blogs/[id]/route.ts', 'export async function DELETE(req, { params }) { await db.blogs.delete(params.id); return new Response(null) }'],
    ]);
    const out = unauthenticatedRoutes(
      [r('/api/notes/:id', 'src/app/api/notes/[id]/route.ts', 'DELETE'), r('/api/admin/images', 'src/app/api/admin/images/route.ts'), r('/api/blogs/:id', 'src/app/api/blogs/[id]/route.ts', 'DELETE')],
      sources,
    );
    expect(out.map((u) => [u.route.path, u.severity, u.signedInOnly ?? false])).toEqual([
      ['/api/admin/images', 'warning', true],
      ['/api/blogs/:id', 'critical', false],
    ]);
  });
});
