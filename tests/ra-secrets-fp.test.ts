import { detectSecrets } from '../src/secrets/detect';
import { redact } from '../src/utils/redact';
import { secretFileFindings } from '../src/secrets/fileFindings';
import type { Finding } from '../src/types';

// Real-app benchmark (0.7.1) false criticals. Values are built at runtime; none is a real key.
const b64 = (o: object): string => Buffer.from(JSON.stringify(o)).toString('base64url');
const jwt = (payload: object): string => `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(payload)}.${'s'.repeat(43)}`;
const high = (text: string): string[] => detectSecrets(text).filter((h) => h.confidence === 'high').map((h) => h.id);

describe('hardcoded-secret false alarms from real AI-built apps', () => {
  it('Supabase Storage signed-URL tokens are not credentials', () => {
    const t = jwt({ url: 'audio-files/song.mp3', iat: 1750000000, exp: 2065000000 });
    expect(high(`  audioUrl: 'https://abc.supabase.co/storage/v1/object/sign/audio-files/song.mp3?token=${t}',`)).toEqual([]);
  });
  it('a JWT as a ?token= on a media URL is low confidence', () => {
    expect(high(`src: 'https://cdn.example-videos.co/videos/clip.mp4?token=${jwt({ key: 'clip-1080p' })}',`)).toEqual([]);
  });
  it('the supabase start demo service key and a Bearer anon key are not secrets', () => {
    expect(high(`const LOCAL_SERVICE_KEY = '${jwt({ iss: 'supabase-demo', role: 'service_role', exp: 1983812996 })}';`)).toEqual([]);
    expect(high(`  'Authorization': \`Bearer ${jwt({ iss: 'supabase', ref: 'abcdefghijklmnop', role: 'anon' })}\`,`)).toEqual([]);
  });
  it('local / compose dev-default database URLs and ${VAR:-x} placeholders are not secrets', () => {
    expect(high(`database_url: "postgresql://postgres:postgres@db:5432/app?sslmode=disable"`)).toEqual([]);
    expect(high(`      DATABASE_URL: postgresql://postgres:postgres@localhost:5432/app_ci?schema=public`)).toEqual([]);
    expect(high(`    "postgresql://cmm_user:cmm_password_dev@localhost:5433/community",`)).toEqual([]);
    expect(high('      - DB_URL=postgresql://${DB_USER:-app}:${DB_PASSWORD:-}@db:5432/${DB_NAME:-app}')).toEqual([]);
    expect(high('#   Supabase: "postgresql://postgres.[project-ref]:[password]@aws-0-[region].pooler.supabase.com:5432/postgres"')).toEqual([]);
  });
  it('still reports real credentials', () => {
    expect(high(`const SERVICE_KEY = '${jwt({ iss: 'supabase', ref: 'abcdefghijklmnop', role: 'service_role' })}';`)).toEqual(['supabase-service-role-jwt']);
    expect(high(`  'Authorization': \`Bearer ${jwt({ sub: 'user-1', role: 'authenticated' })}\`,`)).toContain('bearer-token');
    expect(high(`DATABASE_URL=postgresql://app:Xk82mQp1Zr@db.abcdefghijklmnop.supabase.co:5432/postgres`)).toEqual(['connection-string-credentials']);
    expect(high(`DATABASE_URL=postgresql://postgres:hunter2-prod-Q8@localhost:5432/app`)).toEqual(['connection-string-credentials']);
    expect(high(`const t = '${jwt({ sub: 'svc', scope: 'admin' })}';`)).toEqual(['jwt']);
  });
  it('redaction is unchanged: every one of these values is still masked', () => {
    const t = jwt({ url: 'x/y.mp3', iat: 1, exp: 2 });
    expect(redact(`https://abc.supabase.co/storage/v1/object/sign/x?token=${t}`)).not.toContain(t);
    expect(redact(`postgresql://postgres:postgres@db:5432/app`)).not.toContain(':postgres@');
  });
  it('a Firebase web config JSON apiKey is public; a lone Google API key in JSON is still reported', () => {
    const key = 'AIza' + 'Sy' + 'B'.repeat(33);
    const cfg = JSON.stringify({ projectId: 'demo-app-1', appId: '1:1:web:1', apiKey: key, authDomain: 'demo-app-1.firebaseapp.com' }, null, 2);
    const a: Finding[] = [];
    secretFileFindings('firebase-applet-config.json', cfg, a);
    expect(a).toEqual([]);
    const b: Finding[] = [];
    secretFileFindings('settings.json', JSON.stringify({ mapsKey: key }, null, 2), b);
    expect(b.map((f) => f.rule)).toEqual(['hardcoded-secret']);
  });
});
