import { scanFiles, byRule } from './w2-helpers';

/** True when the name is reported as a critical secret-exposure finding (next-public-secret, or service-role for that name). */
async function hit(name: string): Promise<boolean> {
  const f = await scanFiles({ 'a.ts': `const v = process.env.${name};\n` });
  return byRule(f, 'next-public-secret').length > 0 || f.some((x) => x.rule === 'supabase-service-role' && x.severity === 'critical');
}

describe('w2: publishable keys are public by design', () => {
  it.each([
    'NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY',
    'VITE_STRIPE_PUBLISHABLE_KEY',
    'NEXT_PUBLIC_SUPABASE_ANON_KEY',
    'NEXT_PUBLIC_STRIPE_PUBLIC_KEY',
    'NEXT_PUBLIC_RECAPTCHA_SITE_KEY',
    'NEXT_PUBLIC_POSTHOG_KEY',
    'NEXT_PUBLIC_SENTRY_DSN',
    'NEXT_PUBLIC_MAPBOX_TOKEN',
  ])('does not flag %s', async (n) => {
    expect(await hit(n)).toBe(false);
  });

  it.each([
    'NEXT_PUBLIC_STRIPE_SECRET_KEY',
    'NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY',
    'VITE_OPENAI_API_KEY',
    'NEXT_PUBLIC_ANTHROPIC_API_KEY',
  ])('still flags %s', async (n) => {
    expect(await hit(n)).toBe(true);
  });
});
