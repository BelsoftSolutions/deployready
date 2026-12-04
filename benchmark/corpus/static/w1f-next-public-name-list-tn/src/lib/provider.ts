export function requiredEnv(provider: string): string[] {
  if (provider === 'acme') return ['VITE_ACME_LOGIN', 'VITE_ACME_PASSWORD', 'ACME_API_KEY'];
  return [];
}
