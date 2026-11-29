import { BabelAdapter } from '../src/parser/adapters/BabelAdapter';

// Real-app benchmark (0.7.1): a frontend API wrapper (`request.delete('/enrollments', { data })`) was taken for an
// Express route and reported as a critical unauthenticated DELETE.
const routes = (code: string): string[] => new BabelAdapter().parse('x.ts', code).routes.map((r) => `${r.method} ${r.path}`);

describe('HTTP client calls are not routes', () => {
  it('skips client calls whose last argument is data or config', () => {
    expect(routes([
      "export const api = {",
      "  unenroll: (courseId: number) => request.delete<void>('/enrollments', { data: { course_id: courseId } }),",
      "  create: (body: any) => axios.post('/courses', body),",
      "  rename: (id: number) => http.put('/courses/' + id, { name: 'x' }),",
      "  list: () => request.get('/courses', { params: { page: 1 } }),",
      "};",
    ].join('\n'))).toEqual([]);
  });
  it('still finds real routes', () => {
    expect(routes([
      "import express from 'express';",
      'const router = express.Router();',
      "router.delete('/enrollments/:id', async (req, res) => { res.end(); });",
      "router.post('/courses', requireAuth, coursesController.create);",
      "router.get('/health', asyncHandler(health));",
      "app.put('/a', [auth, handler]);",
    ].join('\n'))).toEqual(['DELETE /enrollments/:id', 'POST /courses', 'GET /health', 'PUT /a']);
  });
});
