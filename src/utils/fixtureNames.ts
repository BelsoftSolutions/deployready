/**
 * File-name based context the path helpers do not cover: env templates with the marker in the middle
 * (`.env.template.production`), hand-written test scripts / API-test collections that sit outside a test folder,
 * and the config files of secret scanners (their rules quote key shapes on purpose).
 */
function norm(relPath: string): string {
  return relPath.replace(/\\/g, '/').replace(/^\.\//, '');
}

const ENV_TEMPLATE_ANYWHERE = /(?:^|\/)\.env(?:\.[\w-]+)*\.(?:example|sample|template|tpl|dist|demo)(?:\.[\w-]+)*$|(?:^|\/)\.?env(?:\.[\w-]+)?\.(?:example|sample|template|tpl|dist|demo)$|(?:^|\/)(?:example|sample|demo|template)\.env$/i;

/** `.env.demo`, `env.example` (no dot), `example.env`, `.env.template`, `.env.example`, `.env.sample`, `.env.dist`, `.env.template.production`, `.env.staging.template`. */
export function isEnvTemplateName(relPath: string): boolean {
  return ENV_TEMPLATE_ANYWHERE.test(norm(relPath));
}

const TESTISH_NAME = /(?:^|\/)(?:test[-_.][^/]*|[^/]*[-_.]tests?(?:[-_.][^/]*)?|tests?)\.(?:[cm]?[jt]sx?|json|ya?ml|py|http|rest|md|txt)$/i;

/** A file named like a test script or API-test collection (`test-auth.js`, `api-tests.json`, `smoke.test.ts`). */
export function isTestishFileName(relPath: string): boolean {
  return TESTISH_NAME.test(norm(relPath));
}

const SCANNER_CONFIG = /(?:^|\/)(?:\.?gitleaks[\w.-]*\.(?:toml|ya?ml|json)|\.gitleaksignore|\.?trufflehog[\w.-]*|\.secrets\.baseline|\.?detect-secrets[\w.-]*|\.secretlintrc[\w.]*|\.?git-secrets[\w.-]*|\.?talisman[\w.-]*)$/i;

/** Config of a secret scanner (gitleaks, trufflehog, detect-secrets, secretlint): it lists key patterns, it does not hold keys. */
export function isSecretScannerConfig(relPath: string): boolean {
  return SCANNER_CONFIG.test(norm(relPath));
}
