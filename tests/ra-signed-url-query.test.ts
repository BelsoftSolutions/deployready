import { detectSecrets } from '../src/secrets/detect';
import { redact } from '../src/utils/redact';

// Real-app benchmark (0.7.1): a Supabase Storage signed URL in a seed migration was a "possible hardcoded secret"
// through its `?token=` query parameter, although the JWT detector already knew it as a signed-URL token.
const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (payload: object) => `${b64({ alg: 'HS256', typ: 'JWT', kid: 'storage-url-signing-key_1' })}.${b64(payload)}.${'Q'.repeat(20)}x${'7'.repeat(22)}`;

describe('Supabase Storage signed URL in a query string', () => {
  const url = (t: string) => `INSERT INTO songs (audio) VALUES ('https://abc.supabase.co/storage/v1/object/sign/audio/a.mp3?token=${t}');`;
  it('is not a secret, and is still redacted', () => {
    const line = url(jwt({ url: 'audio/a.mp3', iat: 1751504906, exp: 2066864906 }));
    expect(detectSecrets(line)).toEqual([]);
    expect(redact(line)).not.toBe(line);
  });
  it('a JWT that carries a user (sub / role) in the query is still reported', () => {
    expect(detectSecrets(url(jwt({ sub: 'user-1', role: 'authenticated', exp: 2066864906 }))).length).toBeGreaterThan(0);
  });
});
