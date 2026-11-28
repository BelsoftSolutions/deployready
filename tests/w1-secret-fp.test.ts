import { detectSecretConfidence } from '../src/secrets/detect';
import { redact } from '../src/utils/redact';

const det = (s: string) => detectSecretConfidence(s);

describe('w1 item 1: dependency versions are not secrets', () => {
  const cases = [
    '"jsonwebtoken": "^9.0.2",',
    '"cookie-parser": "^1.4.7",',
    '"next-auth": "5.0.0-beta.25",',
    '"cookies-next": "^5.1.0",',
    '"cookieconsent": "^3.1.1",',
    '"auth-token-lib": "~1.2.3-beta.25",',
    '"token-thing": ">=1 <2",',
    '"token-thing": "1.x",',
    '"token-thing": "*",',
    '"token-thing": "latest",',
    '"auth-secret-lib": "next",',
    '"auth-secret-lib": "workspace:*",',
    '"auth-secret-lib": "npm:other-pkg@^1.0.0",',
    '"auth-secret-lib": "file:../auth-secret",',
    '"auth-secret-lib": "link:../auth",',
    '"auth-secret-lib": "catalog:",',
    '"auth-secret-lib": "git+https://github.com/org/token-lib.git",',
    '"auth-secret-lib": "https://github.com/org/token-lib",',
  ];
  it.each(cases)('%s not detected', (line) => {
    expect(det(line)).toBeNull();
  });
  it('one-line package.json', () => {
    expect(det('{"dependencies":{"jsonwebtoken":"^9.0.2","cookie-parser":"^1.4.7"}}')).toBeNull();
  });
});

describe('w1 item 2: UI text, messages and field names', () => {
  const cases = [
    'const invalidPasswordErrorMessage = "Invalid password";',
    'errors.passwordError = "Password must be 8 to 18 characters" +',
    '{ "tokenEnv": "DR_ALICE_TOKEN" }',
    "let defaultView = allowPassword ? 'password_signin' : 'email_signin';",
    "credentials: 'same-origin'",
    'const apiKeyLabel = "Enter your key";',
    'passwordMinLength: "eightchars"',
    'const dbPasswordEnv = "SUPABASE_SERVICE_ROLE_KEY";',
    "const secretView = 'email-signin';",
    "token: 'include',",
  ];
  it.each(cases)('%s not detected', (line) => {
    expect(det(line)).toBeNull();
  });
});

describe('w1 item 3: example key bodies are placeholders (detection only)', () => {
  const live = 'sk_' + 'live_';
  it('sequential example body is not reported but still redacted', () => {
    const line = `const k = '${live}51234567890abcdefghijklmnop';`;
    expect(det(line)).toBeNull();
    expect(redact(line)).not.toContain('51234567890abcdefghijklmnop');
  });
  it('repeated char body', () => {
    expect(det(`x = "${live}${'a'.repeat(24)}"`)).toBeNull();
    expect(det(`x = "${live}EXAMPLEkeyEXAMPLEkey12"`)).toBeNull();
  });
  it('random body still critical', () => {
    expect(det(`const k = '${live}Zq8vK2mXw9RtLp4NbC7yHd3F';`)).toBe('high');
  });
});

describe('w1 item 4: must still detect', () => {
  const gh = 'ghp' + '_' + 'Zq8vK2mXw9RtLp4NbC7yHd3FsJ6aGe1UoTiW';
  const cases: [string, 'high' | 'low'][] = [
    ['const password = "Zx9!qPw3rT7vLm2K";', 'low'],
    ['SECRET_KEY = "k9#Lq2!vXz8@Wm4$Rt6^"', 'low'],
    ['"password": "hunter2"', 'low'],
    [`const t = '${gh}';`, 'high'],
    ["const s = 'sk_' + 'live_' + 'Zq8vK2mXw9RtLp4NbC7yHd3F';".replace("'sk_' + 'live_' + '", "'sk_live_") , 'high'],
    ['key = "AKIA' + 'Q7ZK2MXW9RTLP4NB"', 'high'],
    ['DATABASE_URL=postgres://u:realpass@host/db', 'high'],
    ["apiKey: 'random-looking-32-char-value'", 'low'],
  ];
  it.each(cases)('%s', (line, conf) => {
    expect(det(line)).toBe(conf);
  });
});
