import { scanFiles, byRule } from './w2-helpers';

async function rules(file: string, src: string): Promise<string[]> {
  const f = await scanFiles({ [file]: src + '\n' });
  return f.filter((x) => /hardcoded-secret/.test(x.rule)).map((x) => `${x.rule}:${x.severity}`);
}

const REAL = 'k9Xq2LmPv8Zt4Rw7' + 'Bn3Yc6Hd1Js5Fg0A'; // random-looking, built at runtime

describe('w1a possible-hardcoded-secret: false-positive classes', () => {
  it.each([
    ['test file', 'src/auth/session.test.ts', `const API_KEY = 'hunter2-staging-9';`],
    ['__tests__ dir', 'src/__tests__/helpers.ts', `const API_KEY = 'hunter2-staging-9';`],
    ['mock module', 'src/lib/mock-api.ts', `const demoPassword = 'Passw0rd!2024xyz';`],
    ['fixtures dir', 'src/fixtures/users.ts', `export const apiKey = 'hunter2-staging-9';`],
    ['demo dir', 'src/demo/seed.ts', `export const apiKey = 'hunter2-staging-9';`],
    ['example dir', 'examples/app/config.ts', `export const apiKey = 'hunter2-staging-9';`],
    ['demo-named variable', 'src/config.ts', `const demoApiKey = '${REAL}';`],
    ['mock-named variable', 'src/config.ts', `const mockAuthToken = '${REAL}';`],
    ['short prefix constant', 'src/lib/api-keys.ts', `export const API_KEY_PREFIX = 'sk_';`],
    ['prefix constant with env word', 'src/lib/api-keys.ts', `const SECRET_KEY_PREFIX = 'sk_live_';`],
    ['placeholder words', 'src/config.ts', `const API_KEY = 'your-api-key-goes-here-1234';`],
    ['example word', 'src/config.ts', `const API_KEY = 'example_key_abcdef1234';`],
    ['test word in the value, in test code', 'src/a.test.ts', `const SECRET = 'test-anchor-secret-0123456789abcdef';`],
    ['replace word', 'src/config.ts', `const API_TOKEN = 'replace_with_real_token_9';`],
    ['repetitive low entropy', 'src/config.ts', `const SECRET_KEY = 'aaaaaaaaaaaa';`],
    ['lowercase words only', 'src/config.ts', `const SESSION_SECRET_NAME = 'my-session-secret-cookie';`],
    ['stripe publishable key', 'src/config.ts', `const STRIPE_KEY = '${'pk_' + 'live_'}${'aB3dE6gH9jK2mN5pQ8sT1vW4'}';`],
  ])('no finding: %s', async (_n, file, src) => {
    expect(await rules(file, src)).toEqual([]);
  });

  it('a seed script with a bcrypt hash is not a secret', async () => {
    expect(await rules('prisma/seed.ts', `const ADMIN_PASSWORD_HASH = '${'$2b$10$' + 'KL6Eu3/ZrUS8kIJ26jwqLOdnqNpVZ2z6eqvd9SlbdjXsX5LxtjKoy'}';`)).toEqual([]);
  });
  it.each([
    ['storage key name', `const TOKEN_KEY = 'app.token';`],
    ['header name', `const SECRET_HEADER = 'X-Telegram-Bot-Api-Secret-Token';`],
    ['blacklist prefix', `const TOKEN_BLACKLIST_PREFIX = 'blacklisted:';`],
    ['publishable token in a query fragment', `const LOGO_TOKEN = '?token=${'pk_' + 'aB3dE6gH9jK2mN5pQ8sT1v'}';`],
  ])('names and public values: %s', async (_n, src) => {
    expect(await rules('src/config.ts', src)).toEqual([]);
  });

  it('a long random key pasted into a test file is kept as info (real keys leak there too)', async () => {
    expect(await rules('e2e/api.spec.ts', `const API_KEY = '${REAL}';`)).toEqual(['possible-hardcoded-secret:info']);
  });

  it('a google maps browser key in a client component is info, not critical', async () => {
    const key = 'AIza' + 'Sy' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q'.slice(0, 33);
    const out = await rules('src/components/Map.tsx', `const loader = new Loader({ apiKey: '${key}', libraries: ['maps'] }); // google.maps`);
    expect(out).toEqual(['possible-hardcoded-secret:info']);
  });
});

describe('w1a possible-hardcoded-secret: must still detect', () => {
  it('high-entropy literal on a secret-named variable in an edge function', async () => {
    expect(await rules('supabase/functions/send/index.ts', `const PROVIDER_API_KEY = '${REAL}';`)).toEqual(['possible-hardcoded-secret:warning']);
  });
  it('high-entropy literal on a secret-named variable in a server file', async () => {
    expect(await rules('server/config.js', `const apiToken = "${REAL}";`)).toEqual(['possible-hardcoded-secret:warning']);
  });
  it('provider-format key is still critical', async () => {
    expect(await rules('server/mail.js', `const k = '${'sk_' + 'live_' + 'aB3dE6gH9jK2mN5pQ8sT1vW4'}';`)).toEqual(['hardcoded-secret:critical']);
  });
  it('google key used against the Maps REST API from a component stays critical', async () => {
    const key = 'AIza' + 'Sy' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q'.slice(0, 33);
    expect(await rules('src/components/Weather.tsx', 'const r = await fetch(`https://maps.googleapis.com/maps/api/geocode/json?latlng=1,2&key=' + key + '`);')).toEqual(['hardcoded-secret:critical']);
  });
  it('ci workflow test credentials and code fragments are not findings', async () => {
    expect(await rules('.github/workflows/ci.yml', 'jobs:\n  t:\n    env:\n      SECRET_KEY: "ASD123kljaAddS"\n')).toEqual([]);
    expect(await rules('src/auth.ts', "const accessToken = hash.split('access_token=')[1]?.split('&')[0];")).toEqual([]);
  });
  it('google key outside a maps/browser context stays critical', async () => {
    const key = 'AIza' + 'Sy' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q'.slice(0, 33);
    expect(await rules('server/gemini.ts', `const k = '${key}';`)).toEqual(['hardcoded-secret:critical']);
  });
  it('byRule helper still imports', () => {
    expect(byRule([], 'x')).toEqual([]);
  });
});
