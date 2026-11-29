/**
 * Path context: what kind of file a repo-relative path is, judged from the path alone.
 * Used to lower the severity of findings in code that is not shipped (tests, fixtures,
 * examples). Pure and POSIX-normalised so it behaves the same on Windows.
 */

/** Normalise a repo-relative path to forward slashes without a leading "./". */
function norm(relPath: string): string {
  return relPath.replace(/\\/g, '/').replace(/^\.\//, '');
}

const TEST_DIR = /(?:^|\/)(?:tests?|__tests__|test-?utils|test-?helpers|__mocks__|spec|specs|e2e|cypress|playwright|fixtures?|__fixtures__|testdata|test-data|mocks?)\//i;
const TEST_FILE =
  /(?:^|\/)(?:[^/]+\.(?:test|spec|e2e|cy)\.[cm]?[jt]sx?|test_[^/]+\.py|[^/]+_test\.(?:py|go)|conftest\.py|[^/]+\.stories\.[cm]?[jt]sx?)$/i;

/** True for test code, test fixtures, mocks and stories: code that is not deployed. */
export function isTestPath(relPath: string): boolean {
  const p = norm(relPath);
  return TEST_DIR.test(p) || TEST_FILE.test(p);
}

const EXAMPLE_ENV = /(?:^|\/)\.env(?:\.[\w-]+)*\.(?:example|sample|template|tpl|dist|defaults?|schema)$/i;
const EXAMPLE_DIR = /(?:^|\/)(?:examples?|samples?|demo|docs?)\//i;

/** True for env templates such as `.env.example`, `.env.local.example`, `.env.sample`. */
export function isEnvTemplate(relPath: string): boolean {
  return EXAMPLE_ENV.test(norm(relPath));
}

/** True for files under example/sample/demo/docs folders. */
export function isExamplePath(relPath: string): boolean {
  return EXAMPLE_DIR.test(norm(relPath));
}

const SCRIPT_DIR = /(?:^|\/)scripts?\//i;

/** True for files under a top-level-style `scripts/` folder: build, release and CI helpers a developer runs, not request handlers. */
export function isScriptPath(relPath: string): boolean {
  return SCRIPT_DIR.test(norm(relPath));
}

export type PathKind = 'test' | 'example' | 'app';

/** Coarse classification; `test` wins over `example`. */
export function pathKind(relPath: string): PathKind {
  if (isTestPath(relPath)) return 'test';
  if (isExamplePath(relPath) || isEnvTemplate(relPath)) return 'example';
  return 'app';
}
