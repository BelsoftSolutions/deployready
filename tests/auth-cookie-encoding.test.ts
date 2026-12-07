/**
 * `auth supabase` writes the cookie the app's own Supabase library reads (0.8.2 validation:
 * expense.fyi on @supabase/auth-helpers-nextjs 0.8 answered 401 to the @supabase/ssr cookie).
 */
import { detectCookieEncoding, ssrCookieValues, SSR_CHUNK } from '../src/auth/supabaseSession';

const session = { access_token: 'at.jwt.value', refresh_token: 'rt-1', expires_in: 3600, token_type: 'bearer', user: { id: 'u1' } };

describe('cookie format detection from package.json', () => {
  it.each([
    [{ dependencies: { '@supabase/ssr': '^0.5.2' } }, 'base64url'],
    [{ dependencies: { '@supabase/ssr': '^0.8.0' } }, 'base64url'],
    [{ dependencies: { '@supabase/ssr': '0.4.1' } }, 'raw'],
    [{ dependencies: { '@supabase/auth-helpers-nextjs': '^0.8.7' } }, 'auth-helpers'],
    [{ dependencies: { '@supabase/auth-helpers-nextjs': '^0.8.7', '@supabase/ssr': '^0.5.0' } }, 'base64url'],
    [{ devDependencies: { '@supabase/auth-helpers-sveltekit': '0.13.0' } }, 'auth-helpers'],
    [{ dependencies: { '@supabase/supabase-js': '^2' } }, 'base64url'],
    [null, 'base64url'],
  ])('%j -> %s', (pkg, enc) => {
    expect(detectCookieEncoding(pkg as never).encoding).toBe(enc);
  });
});

describe('auth-helpers cookie value', () => {
  it('is the JSON array [access_token, refresh_token, provider_token, provider_refresh_token, factors]', () => {
    const [c] = ssrCookieValues('sb-127-auth-token', session as never, 'auth-helpers');
    expect(c!.name).toBe('sb-127-auth-token');
    expect(JSON.parse(c!.value)).toEqual(['at.jwt.value', 'rt-1', null, null, null]);
  });

  it('is chunked like the other formats when long', () => {
    const long = { ...session, access_token: 'x'.repeat(SSR_CHUNK + 10) };
    const cs = ssrCookieValues('sb-127-auth-token', long as never, 'auth-helpers');
    expect(cs.map((c) => c.name)).toEqual(['sb-127-auth-token.0', 'sb-127-auth-token.1']);
    expect(JSON.parse(cs.map((c) => c.value).join(''))[0]).toBe(long.access_token);
  });
});
