// Dev-only fallback, regenerated on each server start.
const DEV_SECRET = `dev-${Date.now()}-${Math.random().toString(36).slice(2)}`;

export function getSecret(): string {
  const secret = process.env.AUTH_SECRET;
  if (!secret) {
    if (process.env.NODE_ENV === 'production') throw new Error('AUTH_SECRET is required');
    return DEV_SECRET;
  }
  return secret;
}
