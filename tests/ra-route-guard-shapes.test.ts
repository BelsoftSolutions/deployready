import { unauthenticatedRoutes } from '../src/analysis/routeAuth';
import type { Route } from '../src/types';

// Real-app benchmark (0.7.1): guards written as requireCapability('x') middleware, getCallerFromRequest(req),
// or a Python handler reading the Authorization header were reported as "deletes data with no auth check".
const r = (method: string, path: string, file: string, line: number): Route => ({ method, path, file, line, guarded: false } as Route);

describe('more guard shapes', () => {
  it('recognises capability middleware, getCaller*() and a Python authorization header read', () => {
    const sources = new Map([
      ['server/routes/meeting.ts', "router.delete('/state/:room/poll', noCache, requireCapability('poll_manage'), clearPoll);\nrouter.delete('/state/:room/open', clearOpen);\n"],
      ['app/api/keys/route.ts', 'export async function DELETE(request) {\n  const caller = getCallerFromRequest(request);\n  if (!caller) return new Response(null, { status: 401 });\n  await db.key.delete({ where: { id } });\n}\n'],
      ['api/routes.py', '@router.delete("/uninstall/{skill_id}")\nasync def uninstall(skill_id: str, request: Request):\n    auth_token = request.headers.get("authorization", "")\n    if not auth_token:\n        return {"error": "missing"}\n    db.delete(skill_id)\n'],
    ]);
    const out = unauthenticatedRoutes(
      [r('DELETE', '/state/:room/poll', 'server/routes/meeting.ts', 1), r('DELETE', '/state/:room/open', 'server/routes/meeting.ts', 2), r('DELETE', '/api/keys', 'app/api/keys/route.ts', 1), r('DELETE', '/uninstall/{skill_id}', 'api/routes.py', 1)],
      sources,
    );
    expect(out.map((x) => x.route.path)).toEqual(['/state/:room/open']);
  });
});
