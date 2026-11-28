import { isEnvTemplate, isTestPath, pathKind } from '../src/utils/pathContext';

describe('pathContext', () => {
  it.each([
    'tests/a.ts', 'backend/tests/api/test_login.py', 'src/__tests__/x.js', 'a/b.test.ts', 'a/b.spec.tsx',
    'conftest.py', 'pkg/x_test.go', 'cypress/e2e/a.cy.ts', 'test/fixtures/x.json', 'src\\__tests__\\win.ts',
  ])('test path: %s', (p) => expect(isTestPath(p)).toBe(true));

  it.each(['src/app.ts', 'app/api/route.ts', 'lib/contest.ts', 'src/testimonials.tsx', 'latest/x.js'])(
    'not a test path: %s',
    (p) => expect(isTestPath(p)).toBe(false),
  );

  it.each(['.env.example', '.env.local.example', 'web/.env.sample', '.env.template', '.env.dist'])('env template: %s', (p) =>
    expect(isEnvTemplate(p)).toBe(true),
  );
  it.each(['.env', '.env.local', '.env.production', 'example.ts'])('not an env template: %s', (p) =>
    expect(isEnvTemplate(p)).toBe(false),
  );

  it('classifies', () => {
    expect(pathKind('tests/x.ts')).toBe('test');
    expect(pathKind('examples/x.ts')).toBe('example');
    expect(pathKind('src/x.ts')).toBe('app');
  });
});
